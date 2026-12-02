package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
)

func TestPanelDBRestoreRejectsAdmittedWorkBeforeSnapshotOrUnit(t *testing.T) {
	old := panelOperations
	panelOperations = &panelOperationLifecycle{}
	t.Cleanup(func() { panelOperations = old })
	q := &TaskQueue{queue: make(chan *Task, 1), tasks: make(map[string]*Task), lifecycle: panelOperations}
	if _, err := q.EnqueueContext(context.Background(), TaskRestoreBackup, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Shutdown(context.Background()) })
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Panel.BackupDir, cfg.Panel.DataDir = root, root
	if _, err := StartPanelDBRestore(cfg, filepath.Join(root, "panel.json"), "not-opened.sql", ""); !errors.Is(err, ErrPanelOperationsBusy) {
		t.Fatalf("restore did not reject existing task: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("busy restore changed backup directory: %v / %v", entries, err)
	}
}

func TestPanelDBRestoreBarrierTransfersOnlyToStartedUnit(t *testing.T) {
	for _, fail := range []bool{true, false} {
		t.Run(map[bool]string{true: "unit failure reopens", false: "unit owns closed barrier"}[fail], func(t *testing.T) {
			root := t.TempDir()
			oldLifecycle, oldDB, oldCommand, oldInactive := panelOperations, database.DB, panelDBRestoreCommand, panelDBRestoreUnitInactive
			panelOperations = &panelOperationLifecycle{}
			defer func() {
				panelOperations, database.DB, panelDBRestoreCommand, panelDBRestoreUnitInactive = oldLifecycle, oldDB, oldCommand, oldInactive
			}()
			cfg := &config.Config{}
			cfg.Panel.BackupDir, cfg.Panel.DataDir = root, root
			cfg.SQLite.Path = filepath.Join(root, "panel.db")
			db, err := sql.Open("sqlite", cfg.SQLite.Path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.Exec(`CREATE TABLE proof(value TEXT); INSERT INTO proof VALUES('original');
CREATE TABLE admin_users(id INTEGER); CREATE TABLE websites(id INTEGER); CREATE TABLE security_settings(id INTEGER);`); err != nil {
				t.Fatal(err)
			}
			database.DB = db
			selected, err := database.BackupDatabase(filepath.Join(root, "selected"))
			if err != nil {
				t.Fatal(err)
			}
			program := "systemd-run"
			if runtime.GOOS == "windows" {
				program += ".exe"
			}
			if err = os.WriteFile(filepath.Join(root, program), []byte("lookup-only fixture"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", root)
			calls := 0
			configPath := filepath.Join(root, "custom panel.json")
			const requestID = "0123456789abcdef0123456789abcdef"
			unitInactive := true
			panelDBRestoreUnitInactive = func(string) bool { return unitInactive }
			panelDBRestoreCommand = func(name string, args ...string) error {
				calls++
				if name != "systemd-run" {
					t.Fatalf("unexpected command %s", name)
				}
				if len(args) < 4 || args[len(args)-4] != "--config" || args[len(args)-3] != configPath {
					t.Fatalf("restore did not pass the daemon's config: %q", args)
				}
				path := args[len(args)-1]
				data, err := os.ReadFile(path)
				var published panelDBRestorePlan
				if err != nil || json.Unmarshal(data, &published) != nil || !published.VerifyStartup || published.StartupAuthorized {
					t.Fatal("restore handoff did not start with a closed two-phase plan")
				}
				if release, err := panelOperations.acquire(); !errors.Is(err, ErrPanelOperationsClosed) {
					if release != nil {
						release()
					}
					t.Fatalf("unit launched before admission closed: %v", err)
				}
				if fail {
					return errors.New("simulated unit failure")
				}
				return nil
			}
			corrupt := filepath.Join(root, "corrupt.db")
			if err := os.WriteFile(corrupt, []byte("invalid SQLite data"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := StartPanelDBRestore(cfg, configPath, corrupt, requestID); !errors.Is(err, ErrInvalidPanelDBRestoreBackup) {
				t.Fatalf("corrupt backup returned %v", err)
			}
			if calls != 0 || PanelDBRestoreStatusForUI(cfg).Status != "idle" {
				t.Fatal("corrupt backup launched a restore or left a pending status")
			}
			status, err := StartPanelDBRestore(cfg, configPath, selected, requestID)
			if fail != (err != nil) || calls != 1 {
				t.Fatalf("start result=%v calls=%d", err, calls)
			}
			release, gateErr := panelOperations.acquire()
			if fail {
				if gateErr != nil {
					t.Fatalf("failed launch left admission closed: %v", gateErr)
				}
				release()
			} else if !errors.Is(gateErr, ErrPanelOperationsClosed) {
				if release != nil {
					release()
				}
				t.Fatalf("started restore admitted a writer: %v", gateErr)
			}
			if !fail {
				published := PanelDBRestoreStatusForUI(cfg)
				if status.RequestID != requestID || published.RequestID != requestID || published.Status != "running" {
					t.Fatalf("restore request tracking was not published: started=%#v observed=%#v", status, published)
				}
				plan := filepath.Join(root, "panel-db-restore-"+status.ID+".json")
				id := status.ID
				status.Status, status.DatabaseUntouched = "failed", true
				save := func() {
					t.Helper()
					if err := writePanelDBRestoreJSON(PanelDBRestoreStatusPath(cfg), status); err != nil {
						t.Fatal(err)
					}
				}
				mustBlock := func() {
					t.Helper()
					if err := panelOperations.updateBlocker(); !errors.Is(err, ErrPanelOperationsClosed) {
						t.Fatal("restore barrier opened prematurely", err)
					}
				}
				save()
				mustBlock()
				if err := os.Remove(plan); err != nil {
					t.Fatal(err)
				}
				status.ID = "other"
				save()
				mustBlock()
				status.ID, status.DatabaseUntouched = id, false
				save()
				mustBlock()
				status.DatabaseUntouched, unitInactive = true, false
				save()
				mustBlock()
				unitInactive = true
				release, err := panelOperations.acquire()
				if err != nil {
					t.Fatalf("confirmed pre-replacement failure kept the daemon closed: %v", err)
				}
				release()
			}
		})
	}
}

func TestPanelDBRestoreStatusForUIPreservesUnknownAndPreparation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Panel.DataDir = t.TempDir()
	if got := PanelDBRestoreStatusForUI(cfg).Status; got != "idle" {
		t.Fatalf("missing status reported %q", got)
	}
	if err := os.WriteFile(PanelDBRestoreStatusPath(cfg), []byte(`{"status":"success",`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := PanelDBRestoreStatusForUI(cfg).Status; got != "unknown" {
		t.Fatalf("unreadable status reported %q", got)
	}
	panelDBRestorePreparing.Store(true)
	t.Cleanup(func() { panelDBRestorePreparing.Store(false) })
	if got := PanelDBRestoreStatusForUI(cfg).Status; got != "preparing" {
		t.Fatalf("staging operation reported %q", got)
	}
}

func TestBusyAutoUpdatePreservesMaturityAndRetriesNextTick(t *testing.T) {
	root := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(root, "auto.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := database.DB
	database.DB = db
	defer func() { database.DB = old }()
	if _, err = db.Exec(`CREATE TABLE security_settings(skey TEXT PRIMARY KEY,svalue TEXT,description TEXT,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP); CREATE TABLE operation_logs(id INTEGER PRIMARY KEY,operation TEXT,target TEXT,status TEXT,message TEXT)`); err != nil {
		t.Fatal(err)
	}
	mature := time.Now().Add(-time.Hour).Format(time.RFC3339)
	setSecuritySetting("panel_auto_update_last_target_version", "v2.0.1")
	if _, err := db.Exec(`UPDATE security_settings SET updated_at=? WHERE skey='panel_auto_update_last_target_version'`, mature); err != nil {
		t.Fatal(err)
	}
	setSecuritySetting("panel_auto_update_last_attempt_at", mature)
	setSecuritySetting("panel_auto_update_last_check_at", time.Now().Format(time.RFC3339))
	recordPanelUpdateStage("auto", "v2.0.1", "busy", "skipped", ErrPanelOperationsBusy.Error())
	if got := readSecuritySetting("panel_auto_update_last_attempt_at"); got != mature {
		t.Fatalf("busy tick reset maturity: %s", got)
	}
	if got := readSecuritySetting("panel_auto_update_last_check_at"); got != "" {
		t.Fatalf("busy tick consumed check budget: %s", got)
	}
	if got := readSecuritySetting("panel_auto_update_last_stage"); got != "busy" {
		t.Fatalf("missing busy reason: %s", got)
	}
	settings := readAutoUpdateSettings()
	settings.ReleaseDelay = 15 * time.Minute
	if !shouldFetchForAutoUpdate(settings, time.Now()) {
		t.Fatal("busy tick prevented next scheduler retry")
	}
	if wait, waiting := shouldWaitForReleaseDelay(settings, "v2.0.1"); waiting {
		t.Fatalf("mature release restarted delay: %s", wait)
	}
}
