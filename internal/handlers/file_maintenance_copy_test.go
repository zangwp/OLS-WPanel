package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"strings"

	"github.com/gin-gonic/gin"
	"path/filepath"
	"testing"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/database"
)

func TestMaintenanceMoveRechecksSourceBeforeDeletion(t *testing.T) {
	for _, phase := range []string{"unlocked", "expired", "relocking", "locked"} {
		t.Run(phase, func(t *testing.T) {
			setupCacheHelperTestDB(t)
			root, destRoot := t.TempDir(), t.TempDir()
			source := filepath.Join(root, "wp-content", "plugins", "moved")
			dest := filepath.Join(destRoot, "moved")
			if err := os.MkdirAll(source, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(source, "plugin.php"), []byte("<?php // fixture"), 0644); err != nil {
				t.Fatal(err)
			}
			db := database.GetDB()
			if _, err := db.Exec(`UPDATE websites SET web_root=?,file_lock_enabled=0,file_lock_mode='strict',maintenance_security=json_object('window',json_object('id','move-window','state','unlocked','expires',?)) WHERE id=1`, root, time.Now().Unix()+600); err != nil {
				t.Fatal(err)
			}
			items := []fileTransferItem{{name: "moved", src: source, dest: dest}}
			// The source passes the real move precheck and its data is copied.
			// Site 0 keeps the destination writable independently of source state.
			if err := checkTransferFileLock(1, 0, items, true); err != nil {
				t.Fatalf("move precheck: %v", err)
			}
			if err := copyFileOrDirWithOverwrite(root, destRoot, source, dest, nil, false, fileCopyWriteGuard(0)); err != nil {
				t.Fatal(err)
			}
			// Deterministically model expiry/relock between copying and deletion.
			var err error
			switch phase {
			case "expired":
				_, err = db.Exec(`UPDATE websites SET maintenance_security=json_set(maintenance_security,'$.window.expires',0) WHERE id=1`)
			case "relocking":
				_, err = db.Exec(`UPDATE websites SET maintenance_security=json_set(maintenance_security,'$.window.state','relocking') WHERE id=1`)
			case "locked":
				_, err = db.Exec(`UPDATE websites SET maintenance_security='{}',file_lock_enabled=1,file_lock_apply_status='ready' WHERE id=1`)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = renameSitePath(1, root, source, filepath.Join(root, "moved"), false)
			if phase == "unlocked" {
				if err != nil {
					t.Fatalf("valid window: %v", err)
				}
				if _, err := os.Stat(source); !os.IsNotExist(err) {
					t.Fatalf("source was not removed: %v", err)
				}
			} else {
				if !isFileLockWriteError(err) {
					t.Fatalf("source deletion allowed after %s: %v", phase, err)
				}
				if data, err := os.ReadFile(filepath.Join(source, "plugin.php")); err != nil || string(data) != "<?php // fixture" {
					t.Fatalf("source not preserved: %q %v", data, err)
				}
			}
			if data, err := os.ReadFile(filepath.Join(dest, "plugin.php")); err != nil || string(data) != "<?php // fixture" {
				t.Fatalf("destination copy not preserved: %q %v", data, err)
			}
		})
	}
}

func TestMaintenanceSameSiteRenameRechecksBeforeMutation(t *testing.T) {
	for _, phase := range []string{"unlocked", "expired", "relocking", "locked"} {
		t.Run(phase, func(t *testing.T) {
			setupCacheHelperTestDB(t)
			root := t.TempDir()
			source := filepath.Join(root, "wp-content", "plugins", "source.php")
			dest := filepath.Join(root, "wp-content", "plugins", "dest.php")
			if err := os.MkdirAll(filepath.Dir(source), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte("<?php // fixture"), 0644); err != nil {
				t.Fatal(err)
			}
			db := database.GetDB()
			if _, err := db.Exec(`UPDATE websites SET web_root=?,file_lock_enabled=0,file_lock_mode='strict',maintenance_security=json_object('window',json_object('id','rename-window','state','unlocked','expires',?)) WHERE id=1`, root, time.Now().Unix()+600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch phase {
			case "expired":
				_, err = db.Exec(`UPDATE websites SET maintenance_security=json_set(maintenance_security,'$.window.expires',0) WHERE id=1`)
			case "relocking":
				_, err = db.Exec(`UPDATE websites SET maintenance_security=json_set(maintenance_security,'$.window.state','relocking') WHERE id=1`)
			case "locked":
				_, err = db.Exec(`UPDATE websites SET maintenance_security='{}',file_lock_enabled=1,file_lock_apply_status='ready' WHERE id=1`)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = renameSitePath(1, root, source, dest, false)
			if phase == "unlocked" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(dest); err != nil {
					t.Fatal("destination missing after valid rename")
				}
				return
			}
			if !isFileLockWriteError(err) {
				t.Fatalf("rename allowed after %s: %v", phase, err)
			}
			if _, err := os.Stat(source); err != nil {
				t.Fatal("source changed after rejected rename")
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("destination created after rejected rename")
			}
		})
	}
}

func TestMaintenanceCopyChecksDuringActualTraversal(t *testing.T) {
	for _, phase := range []string{"expired", "relocking", "locked"} {
		t.Run(phase, func(t *testing.T) {
			setupCacheHelperTestDB(t)
			root, source := t.TempDir(), t.TempDir()
			dest := filepath.Join(root, "wp-content", "plugins", "copied")
			if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"a.php", "b.php"} {
				if err := os.WriteFile(filepath.Join(source, name), []byte("<?php"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			db := database.GetDB()
			_, err := db.Exec(`UPDATE websites SET web_root=?,file_lock_enabled=0,file_lock_mode='strict',maintenance_security=json_object('window',json_object('id','test-window','state','unlocked','expires',?)) WHERE id=1`, root, time.Now().Unix()+600)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkFileLockCopyDestination(fileLockSite(1), source, dest); err != nil {
				t.Fatalf("precheck: %v", err)
			}
			guard := func(path string, dir bool) error {
				if filepath.Base(path) == "b.php" {
					if _, err := os.Stat(filepath.Join(dest, "a.php")); err != nil {
						t.Fatal("first file not copied")
					}
					switch phase {
					case "expired":
						_, err = db.Exec(`UPDATE websites SET maintenance_security=json_set(maintenance_security,'$.window.expires',0)`)
					case "relocking":
						_, err = db.Exec(`UPDATE websites SET maintenance_security=json_set(maintenance_security,'$.window.state','relocking')`)
					case "locked":
						_, err = db.Exec(`UPDATE websites SET maintenance_security='{}',file_lock_enabled=1,file_lock_apply_status='ready'`)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				return fileCopyWriteGuard(1)(path, dir)
			}
			if err := copyFileOrDirWithOverwrite(source, root, source, dest, nil, false, guard); !isFileLockWriteError(err) {
				t.Fatalf("copy allowed after %s: %v", phase, err)
			}
			if _, err := os.Stat(filepath.Join(dest, "b.php")); !os.IsNotExist(err) {
				t.Fatal("opened a new file after relock")
			}
		})
	}
}

func TestMergedMoveKeepsOpenWriterOnDestination(t *testing.T) {
	root := t.TempDir()
	source, dest := filepath.Join(root, "source"), filepath.Join(root, "dest")
	for _, dir := range []string{source, dest} {
		if err := os.MkdirAll(filepath.Join(dir, "deep"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "deep", "note"), []byte("before"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(filepath.Join(source, "deep", "note"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := renameSitePath(0, root, source, dest, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(" later"); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(dest, "deep", "note"))
	if err != nil || string(content) != "before later" {
		t.Fatalf("write lost: %q %v", content, err)
	}
	if _, err := os.Lstat(source); !os.IsNotExist(err) {
		t.Fatal("source not removed", err)
	}
}

func TestManagedDirectoryOwnerRunsOnlyForNewDirectories(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "existing")
	if err := os.Mkdir(existing, 0755); err != nil {
		t.Fatal(err)
	}
	created := 0
	owner := func(f *os.File) error {
		info, err := f.Stat()
		if err != nil || !info.IsDir() {
			t.Fatal("expected held directory", err)
		}
		created++
		return nil
	}
	for i := 0; i < 2; i++ {
		if err := mkdirManagedPath(root, filepath.Join(existing, "one", "two"), 0755, owner); err != nil {
			t.Fatal(err)
		}
	}
	if created != 2 {
		t.Fatalf("ownership updates = %d, want 2", created)
	}
}

func TestCrossSiteMoveReportsRetainedOriginal(t *testing.T) {
	source, target := setupFileMutationSites(t)
	useFileMutationTestKernel(t)
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.GetDB().Exec("UPDATE websites SET system_user=? WHERE id=2", account.Username); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("tree", "nested", "note")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(source, rel)), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, rel), []byte("before"), 0644); err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(out)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/files/move", strings.NewReader(`{"site_id":1,"dest_site_id":2,"src_path":"/","dest_path":"/","names":["tree"]}`))
	c.Request.Header.Set("Content-Type", "application/json")
	(&FileHandler{}).Move(c)
	var result struct {
		Success bool
		Data    struct {
			Performed string
			Retained  bool `json:"source_retained"`
			Copied    int
		}
	}
	if err := json.Unmarshal(out.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if out.Code != 200 || !result.Success || result.Data.Performed != "copy" || !result.Data.Retained || result.Data.Copied != 1 {
		t.Fatalf("response=%d %s", out.Code, out.Body.String())
	}
	if err := os.WriteFile(filepath.Join(source, rel), []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(target, rel)); err != nil || string(data) != "before" {
		t.Fatalf("target=%q err=%v", data, err)
	}
}

func TestDirectoryCopyRejectsAliasCycle(t *testing.T) {
	root, output := t.TempDir(), t.TempDir()
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Skip(err)
	}
	if err := copyFileOrDir(root, output, root, filepath.Join(output, "copy")); err == nil {
		t.Fatal("accepted directory cycle")
	}
	if _, err := os.Lstat(filepath.Join(output, "copy", "loop", "loop")); !os.IsNotExist(err) {
		t.Fatal("revisited directory", err)
	}
}
