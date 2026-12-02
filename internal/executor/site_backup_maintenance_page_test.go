package executor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSiteBackupMaintenancePageCleanup(t *testing.T) {
	const marker = "a31a9b36-2d77-4d82-8f55-b64fe66f4474"
	dir, err := createSiteBackupMaintenancePage(t.TempDir(), marker)
	if err != nil {
		t.Fatal(err)
	}
	if err := removeSiteBackupMaintenancePage(dir, "b"+marker[1:]); err == nil {
		t.Fatal("accepted another operation's marker")
	}
	extra := filepath.Join(dir, "extra.txt")
	if err := os.WriteFile(extra, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeSiteBackupMaintenancePage(dir, marker); err == nil {
		t.Fatal("accepted unexpected directory contents")
	}
	if data, err := os.ReadFile(extra); err != nil || string(data) != "keep" {
		t.Fatalf("unexpected file changed: %q, %v", data, err)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := removeSiteBackupMaintenancePage(dir, marker); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("maintenance page directory remains: %v", err)
	}
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := removeSiteBackupMaintenancePage(dir, marker); err != nil {
		t.Fatalf("cleanup interrupted after marker removal did not resume: %v", err)
	}
}
