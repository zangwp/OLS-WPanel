package executor

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/config"
)

func TestRunPanelDBRestorePlanStopsBeforeReplaceAndReportsSuccess(t *testing.T) {
	root := t.TempDir()
	cfg, plan := panelDBRestoreTestPlan(t, root, "current", "selected", "safe")
	writeTestRestorePlan(t, plan)
	writeTestFile(t, plan.DBPath+"-wal", "wal")
	writeTestFile(t, plan.DBPath+"-shm", "shm")
	writeTestFile(t, plan.DBPath+"-journal", "journal")

	var commands []string
	restorePanelDBRestoreHooks(t, func(name string, args ...string) error {
		commands = append(commands, name+" "+args[0]+" "+args[1])
		return nil
	}, func(string, time.Duration) error { return nil })
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err != nil {
		t.Fatal(err)
	}
	if got := readTestDBMarker(t, plan.DBPath); got != "selected" {
		t.Fatalf("restored database = %q", got)
	}
	if _, err := os.Stat(plan.DBPath + "-wal"); !os.IsNotExist(err) {
		t.Fatal("WAL sidecar was not removed")
	}
	if _, err := os.Stat(plan.DBPath + "-journal"); !os.IsNotExist(err) {
		t.Fatal("rollback journal was not removed")
	}
	if want := []string{"systemctl stop ols-wpanel", "systemctl start ols-wpanel"}; !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands = %#v, want %#v", commands, want)
	}
	if status := readTestRestoreStatus(t, plan.StatusPath); status.Status != "success" {
		t.Fatalf("status = %#v", status)
	}
	if _, err := os.Stat(plan.PlanPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("completed restore kept a pending plan: %v", err)
	}
}

func TestRunPanelDBRestorePlanRollsBackAfterHealthFailure(t *testing.T) {
	root := t.TempDir()
	cfg, plan := panelDBRestoreTestPlan(t, root, "current", "selected", "safe")
	plan.RequestID = "0123456789abcdef0123456789abcdef"
	writeTestRestorePlan(t, plan)
	checks := 0
	restorePanelDBRestoreHooks(t, func(string, ...string) error { return nil }, func(string, time.Duration) error {
		checks++
		if checks == 1 {
			return errors.New("unhealthy restored database")
		}
		return nil
	})
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err != nil {
		t.Fatal(err)
	}
	if got := readTestDBMarker(t, plan.DBPath); got != "safe" {
		t.Fatalf("rolled back database = %q", got)
	}
	if status := readTestRestoreStatus(t, plan.StatusPath); status.Status != "rolled_back" || status.RequestID != plan.RequestID {
		t.Fatalf("status = %#v", status)
	}
}

func TestRunPanelDBRestorePlanReportsRollbackFailure(t *testing.T) {
	root := t.TempDir()
	cfg, plan := panelDBRestoreTestPlan(t, root, "current", "selected", "safe")
	writeTestRestorePlan(t, plan)
	if err := os.Remove(plan.SafeBackup); err != nil {
		t.Fatal(err)
	}
	restorePanelDBRestoreHooks(t, func(string, ...string) error {
		t.Fatal("service touched without a verified safety backup")
		return nil
	}, func(string, time.Duration) error {
		return errors.New("unhealthy")
	})
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("RunPanelDBRestorePlan error = nil, want rollback failure")
	}
	if status := readTestRestoreStatus(t, plan.StatusPath); status.Status != "failed" || !status.DatabaseUntouched {
		t.Fatalf("status = %#v", status)
	}
}

func TestPanelDBMaintenanceCoordinatesCLIAndRestoreWorker(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	writeTestRestorePlan(t, plan)
	writer, err := AcquirePanelDBWriter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer writer()
	secondWriter, err := AcquirePanelDBWriter(cfg)
	if err != nil {
		t.Fatalf("concurrent CLI writer was blocked: %v", err)
	}
	secondWriter()
	restorePanelDBRestoreHooks(t, func(string, ...string) error {
		t.Fatal("restore touched the service with a CLI writer still admitted")
		return nil
	}, func(string, time.Duration) error { return nil })
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("restore ran with a CLI writer still using the database")
	}
	if got := readTestDBMarker(t, plan.DBPath); got != "current" {
		t.Fatalf("busy restore changed the database: %q", got)
	}
	writer()
	maintenance, err := lockPanelDatabase(cfg, syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer maintenance()
	if unlock, err := AcquirePanelDBWriter(cfg); !errors.Is(err, errPanelDatabaseBusy) {
		if unlock != nil {
			unlock()
		}
		t.Fatalf("CLI was not stopped during database replacement: %v", err)
	}
}

func TestRunPanelDBRestorePlanDoesNotOverwriteLiveDatabaseWhenRollbackStopFails(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	writeTestRestorePlan(t, plan)
	var commands []string
	stops := 0
	restorePanelDBRestoreHooks(t, func(name string, args ...string) error {
		commands = append(commands, name+" "+args[0]+" "+args[1])
		if args[0] == "stop" {
			stops++
			if stops == 2 {
				// The unhealthy process still owns the restored database and WAL.
				writeTestFile(t, plan.DBPath, "live-restored-database")
				writeTestFile(t, plan.DBPath+"-wal", "live-wal")
				return errors.New("service could not be stopped")
			}
		}
		return nil
	}, func(string, time.Duration) error { return errors.New("unhealthy") })
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("expected rollback stop failure")
	}
	if got := readTestFile(t, plan.DBPath); got != "live-restored-database" {
		t.Fatalf("live database was overwritten: %q", got)
	}
	if got := readTestFile(t, plan.DBPath+"-wal"); got != "live-wal" {
		t.Fatalf("live WAL changed: %q", got)
	}
	if got := readTestDBMarker(t, plan.SafeBackup); got != "safe" {
		t.Fatalf("safety backup changed: %q", got)
	}
	want := []string{"systemctl stop ols-wpanel", "systemctl start ols-wpanel", "systemctl stop ols-wpanel"}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands=%v, want %v", commands, want)
	}
	if status := readTestRestoreStatus(t, plan.StatusPath); status.Status != "failed" || status.SafeBackupName != filepath.Base(plan.SafeBackup) {
		t.Fatalf("status=%+v", status)
	}
	if pending := PendingPanelDBRestorePath(cfg); pending != plan.PlanPath {
		t.Fatalf("failed replacement should keep the maintenance gate: %q", pending)
	}
}

func TestRunPanelDBRestorePlanDoesNotStartWithUnremovedSQLiteSidecars(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		name := "selected-backup"
		if rollback {
			name = "rollback-backup"
		}
		t.Run(name, func(t *testing.T) {
			cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
			writeTestRestorePlan(t, plan)
			obstructSidecar := func() {
				if err := os.Mkdir(plan.DBPath+"-wal", 0700); err != nil {
					t.Fatal(err)
				}
				writeTestFile(t, filepath.Join(plan.DBPath+"-wal", "retain"), "block deletion")
			}
			if !rollback {
				obstructSidecar()
			}
			starts := 0
			restorePanelDBRestoreHooks(t, func(_ string, args ...string) error {
				if args[0] == "start" {
					starts++
				}
				return nil
			}, func(string, time.Duration) error {
				obstructSidecar()
				return errors.New("unhealthy")
			})
			if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
				t.Fatal("expected sidecar cleanup failure")
			}
			wantStarts := 0
			wantDatabase := "current"
			if rollback {
				wantStarts, wantDatabase = 1, "selected"
			}
			if starts != wantStarts {
				t.Fatalf("started with old sidecars: starts=%d, want %d", starts, wantStarts)
			}
			if got := readTestDBMarker(t, plan.DBPath); got != wantDatabase {
				t.Fatalf("database=%q, want %q", got, wantDatabase)
			}
			if status := readTestRestoreStatus(t, plan.StatusPath); status.Status != "failed" || status.DatabaseUntouched {
				t.Fatalf("status=%+v", status)
			}
		})
	}
}

func panelDBRestoreTestPlan(t *testing.T, root, current, selected, safe string) (*config.Config, panelDBRestorePlan) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Panel.DataDir, cfg.Panel.BackupDir, cfg.Panel.Port = root, root, 8080
	cfg.SQLite.Path = filepath.Join(root, "panel.db")
	backupDir := filepath.Join(root, "panel-db")
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plan := panelDBRestorePlan{
		ID: "1234", DBPath: cfg.SQLite.Path, BackupPath: filepath.Join(backupDir, "selected.db"),
		SafeBackup: filepath.Join(backupDir, "safe.db"), StatusPath: PanelDBRestoreStatusPath(cfg),
		PlanPath: filepath.Join(root, "panel-db-restore-1234.json"), HealthURL: healthURL(cfg),
	}
	for path, marker := range map[string]string{plan.DBPath: current, plan.BackupPath: selected, plan.SafeBackup: safe} {
		writeTestFile(t, path, "")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`CREATE TABLE admin_users(id INTEGER); CREATE TABLE websites(id INTEGER);
CREATE TABLE security_settings(id INTEGER); CREATE TABLE proof(value TEXT);`)
		if err == nil {
			_, err = db.Exec("INSERT INTO proof VALUES (?)", marker)
		}
		_ = db.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return cfg, plan
}

func readTestDBMarker(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var marker string
	if err := db.QueryRow("SELECT value FROM proof").Scan(&marker); err != nil {
		t.Fatal(err)
	}
	return marker
}

func restorePanelDBRestoreHooks(t *testing.T, command func(string, ...string) error, wait func(string, time.Duration) error) {
	t.Helper()
	oldCommand, oldWait, oldStop := panelDBRestoreCommand, panelDBRestoreWaitHealth, panelDBRestoreStopAndWait
	panelDBRestoreCommand, panelDBRestoreWaitHealth = command, wait
	panelDBRestoreStopAndWait = func(time.Duration) error { return command("systemctl", "stop", "ols-wpanel") }
	t.Cleanup(func() {
		panelDBRestoreCommand, panelDBRestoreWaitHealth, panelDBRestoreStopAndWait = oldCommand, oldWait, oldStop
	})
}

func writeTestRestorePlan(t *testing.T, plan panelDBRestorePlan) {
	t.Helper()
	if err := writePanelDBRestoreJSON(plan.PlanPath, plan); err != nil {
		t.Fatal(err)
	}
}

func writeTestFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readTestRestoreStatus(t *testing.T, path string) PanelDBRestoreStatus {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var status PanelDBRestoreStatus
	if err := json.Unmarshal(data, &status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestInterruptedInstallerMarkerBlocksIndependentWriters(t *testing.T) {
	cfg, _ := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	path := cfg.SQLite.Path + ".install-repair.pending"
	writeTestFile(t, path, "pending")
	if PendingPanelInstallRepairPath(cfg) != path {
		t.Fatal("daemon did not see shell installer marker")
	}
	if release, err := AcquirePanelDBWriter(cfg); !errors.Is(err, errPanelDatabaseBusy) {
		if release != nil {
			release()
		}
		t.Fatalf("task admitted before shell repair acceptance: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	release, err := AcquirePanelDBWriter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	release()
}
