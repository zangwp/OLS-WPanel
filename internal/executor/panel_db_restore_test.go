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
	var probes []string
	if err := writePanelDBRestoreJSON(plan.StatusPath, PanelDBRestoreStatus{ID: plan.ID, Status: "running", UpdatedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := PanelDBRestoreDecision(cfg, plan.PlanPath, false); err != nil || ok {
		t.Fatal("legacy workers must wait for their terminal result", err)
	}
	restorePanelDBRestoreHooks(t, func(name string, args ...string) error {
		commands = append(commands, name+" "+args[0]+" "+args[1])
		return nil
	}, func(url string, _ time.Duration) error {
		probes = append(probes, url)
		if ok, err := PanelDBRestoreDecision(cfg, plan.PlanPath, true); ok || err != nil {
			t.Fatal("restore was recorded as accepted before normal startup verification")
		}
		if release, err := AcquirePanelDBWriter(cfg); !errors.Is(err, errPanelDatabaseBusy) {
			if release != nil {
				release()
			}
			t.Fatalf("CLI writer admitted during %s: %v", url, err)
		}
		if _, err := os.Stat(plan.PlanPath); err != nil {
			t.Fatal("restore plan was lost during verification", err)
		}
		if _, err := os.Stat(plan.SafeBackup); err != nil {
			t.Fatal("safety backup was lost during verification", err)
		}
		authorized, err := PanelDBRestoreDecision(cfg, plan.PlanPath, false)
		if err != nil || authorized != (url != plan.HealthURL) {
			t.Fatalf("unexpected startup gate at %s: %v", url, err)
		}
		return nil
	})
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
	if want := []string{plan.HealthURL, "http://127.0.0.1:8080/readyz"}; !reflect.DeepEqual(probes, want) {
		t.Fatalf("health probes=%v, want %v", probes, want)
	}
	ok, err := PanelDBRestoreDecision(cfg, plan.PlanPath, true)
	other, _ := PanelDBRestoreDecision(cfg, plan.PlanPath+"-other", true)
	if err != nil || !ok || other {
		t.Fatal("final acceptance must match the exact restore")
	}
	if _, err := os.Stat(plan.PlanPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("completed restore kept a pending plan: %v", err)
	}
	release, err := AcquirePanelDBWriter(cfg)
	if err != nil {
		t.Fatalf("completed restore kept the CLI writer locked: %v", err)
	}
	release()
}

func TestPanelDBRestoreLostStatusKeepsNewDaemonAndWritersGated(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	plan.VerifyStartup = true
	writeTestRestorePlan(t, plan)
	if err := os.Remove(plan.StatusPath); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"", "{", `{"id":"789","status":"success"}`} {
		if status != "" {
			writeTestFile(t, plan.StatusPath, status)
		}
		initial, err := PanelDBRestoreDecision(cfg, plan.PlanPath, false)
		final, finalErr := PanelDBRestoreDecision(cfg, plan.PlanPath, true)
		if PendingPanelDBRestorePath(cfg) != plan.PlanPath || initial || final || err == nil || finalErr == nil {
			t.Fatal("unreadable restore status released startup")
		}
		if release, err := AcquirePanelDBWriter(cfg); err == nil {
			release()
			t.Fatal("unreadable restore status admitted CLI writer")
		}
	}
}

func TestPanelDBRestoreUnusableStatusWithoutPlanBlocksWriters(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	for _, status := range []string{"{", "{}", `{"status":"running"}`, `{"id":"123","status":"invalid"}`, `{"id":"123","status":"success","requires_recovery":true}`} {
		writeTestFile(t, plan.StatusPath, status)
		if pending := PendingPanelDBRestorePath(cfg); pending != plan.StatusPath {
			t.Fatalf("startup admitted an unreadable restore journal: %s", pending)
		}
		if ok, err := PanelDBRestoreDecision(cfg, plan.StatusPath, false); err == nil || ok {
			t.Fatal("invalid status authorized the daemon")
		}
		if release, err := AcquirePanelDBWriter(cfg); err == nil {
			release()
			t.Fatal("invalid status admitted a CLI writer")
		}
	}
	if err := os.Remove(plan.StatusPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", plan.StatusPath); err != nil {
		t.Fatal(err)
	}
	if PendingPanelDBRestorePath(cfg) != plan.StatusPath || PanelDBRestoreStatusForUI(cfg).Status != "unknown" {
		t.Fatal("dangling link treated as absence of a journal")
	}
}

func TestPanelDBRestoreInterruptedAfterAuthorizationStopsBothPhases(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "selected", "selected", "safe")
	plan.VerifyStartup, plan.StartupAuthorized = true, true
	writeTestRestorePlan(t, plan)
	if err := writePanelDBRestoreJSON(plan.StatusPath, PanelDBRestoreStatus{ID: plan.ID, Status: "running", UpdatedAt: time.Now().Add(-time.Minute).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	original := panelDBRestoreUnitInactive
	defer func() { panelDBRestoreUnitInactive = original }()
	panelDBRestoreUnitInactive = func(unit string) bool { return unit == "ols-wpanel-db-restore-"+plan.ID+".service" }
	for _, final := range []bool{true, false} {
		if accepted, err := PanelDBRestoreDecision(cfg, plan.PlanPath, final); accepted || err == nil {
			t.Fatal("dead restore worker left the daemon waiting or running", final, err)
		}
	}
	if ReadPanelDBRestoreStatus(cfg).Status != "failed" || PendingPanelDBRestorePath(cfg) != plan.PlanPath ||
		readTestDBMarker(t, plan.SafeBackup) != "safe" || readTestDBMarker(t, plan.DBPath) != "selected" {
		t.Fatal("worker interruption did not preserve the failed plan and recovery evidence")
	}
	if err := os.Remove(plan.PlanPath); err != nil {
		t.Fatal(err)
	}
	if PendingPanelDBRestorePath(cfg) != plan.PlanPath {
		t.Fatal("lost plan reopened a restore still awaiting operator recovery")
	}
}

func TestPanelDBRestoreWaitsForCommittedResult(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "selected", "selected", "safe")
	writeTestRestorePlan(t, plan)
	if err := writePanelDBRestoreJSON(plan.StatusPath, PanelDBRestoreStatus{ID: plan.ID, Status: "success"}); err != nil {
		t.Fatal(err)
	}
	original := panelDBRestoreUnitInactive
	defer func() { panelDBRestoreUnitInactive = original }()
	for _, inactive := range []bool{false, true} {
		panelDBRestoreUnitInactive = func(string) bool { return inactive }
		accepted, err := PanelDBRestoreDecision(cfg, plan.PlanPath, true)
		if accepted || (err != nil) != inactive || PendingPanelDBRestorePath(cfg) != plan.PlanPath {
			t.Fatal("an uncommitted result released the daemon", inactive, err)
		}
	}
	release, err := lockPanelDatabase(cfg, syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := os.Remove(plan.PlanPath); err != nil {
		t.Fatal(err)
	}
	if accepted, err := PanelDBRestoreDecision(cfg, plan.PlanPath, true); err != nil || accepted || PendingPanelDBRestorePath(cfg) != plan.PlanPath {
		t.Fatal("daemon accepted a visible unlink while its worker still owned the commit")
	}
	release()
	if accepted, err := PanelDBRestoreDecision(cfg, plan.PlanPath, true); err != nil || !accepted || PendingPanelDBRestorePath(cfg) != "" {
		t.Fatal("daemon remained blocked after the worker committed")
	}
}

func TestPanelDBRestorePreservesStagedInputsOnPlanRemovalError(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	staged := filepath.Join(cfg.Panel.DataDir, ".panel-db-restore-input-fixture")
	if err := os.Rename(filepath.Dir(plan.BackupPath), staged); err != nil {
		t.Fatal(err)
	}
	plan.InputDir = staged
	plan.BackupPath = filepath.Join(staged, filepath.Base(plan.BackupPath))
	plan.SafeBackup = filepath.Join(staged, filepath.Base(plan.SafeBackup))
	writeTestRestorePlan(t, plan)
	var commands []string
	restorePanelDBRestoreHooks(t, func(_ string, args ...string) error {
		commands = append(commands, args[0])
		return nil
	}, func(url string, _ time.Duration) error {
		if url != plan.HealthURL {
			if err := os.Remove(plan.PlanPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(plan.PlanPath, 0700); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(plan.PlanPath, "block-cleanup"), "")
		}
		return nil
	})
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("failed plan removal reported a successful restore")
	}
	status := ReadPanelDBRestoreStatus(cfg)
	if !reflect.DeepEqual(commands, []string{"stop", "start", "stop"}) || status.Status != "failed" || !status.RequiresRecovery ||
		readTestDBMarker(t, plan.SafeBackup) != "safe" || readTestDBMarker(t, plan.BackupPath) != "selected" {
		t.Fatalf("lost recovery evidence or opened daemon: status=%+v commands=%v", status, commands)
	}
}

func TestPanelDBRestoreKeepsEvidenceIfResultCannotBePublished(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	writeTestRestorePlan(t, plan)
	var commands []string
	restorePanelDBRestoreHooks(t, func(_ string, args ...string) error {
		commands = append(commands, args[0])
		return nil
	}, func(url string, _ time.Duration) error {
		if url != plan.HealthURL {
			if err := os.Remove(plan.StatusPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(plan.StatusPath, 0700); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("restore accepted a result that could not be written")
	}
	accepted, _ := PanelDBRestoreDecision(cfg, plan.PlanPath, true)
	if !reflect.DeepEqual(commands, []string{"stop", "start", "stop"}) ||
		PendingPanelDBRestorePath(cfg) != plan.PlanPath || accepted {
		t.Fatal("failed result publication must keep the panel stopped and gated")
	}
	if readTestDBMarker(t, plan.SafeBackup) != "safe" || readTestDBMarker(t, plan.BackupPath) != "selected" {
		t.Fatal("lost evidence after the result could not be written")
	}
}

func TestPanelDBRestoreKeepsEvidenceIfDeferredStartupFails(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	writeTestRestorePlan(t, plan)
	var commands []string
	restorePanelDBRestoreHooks(t, func(_ string, args ...string) error {
		commands = append(commands, args[0])
		return nil
	}, func(url string, _ time.Duration) error {
		if url == plan.HealthURL {
			return nil
		}
		return errors.New("deferred startup failed")
	})
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("restore reported success on maintenance health alone")
	}
	if !reflect.DeepEqual(commands, []string{"stop", "start", "stop"}) {
		t.Fatalf("failed startup commands: %v", commands)
	}
	if readTestDBMarker(t, plan.DBPath) != "selected" || readTestDBMarker(t, plan.SafeBackup) != "safe" {
		t.Fatal("post-hook failure must preserve the selected DB and original safety copy")
	}
	accepted, _ := PanelDBRestoreDecision(cfg, plan.PlanPath, true)
	if readTestRestoreStatus(t, plan.StatusPath).Status != "failed" || PendingPanelDBRestorePath(cfg) != plan.PlanPath || accepted {
		t.Fatal("failed recovery released the maintenance gate")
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
	writeTestRestorePlan(t, plan)
	restorePanelDBRestoreHooks(t, func(string, ...string) error {
		t.Fatal("restore touched the service with a CLI writer still admitted")
		return nil
	}, func(string, time.Duration) error { return nil })
	if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
		t.Fatal("restore ran with a CLI writer still using the database")
	}
	if _, err := os.Stat(plan.PlanPath); err != nil || ReadPanelDBRestoreStatus(cfg).Status != "running" {
		t.Fatalf("unadmitted worker modified another operation's plan or status: %v", err)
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

func TestRunPanelDBRestorePlanDoesNotReplayTerminalOrAuthorizedPlan(t *testing.T) {
	cfg, plan := panelDBRestoreTestPlan(t, t.TempDir(), "current", "selected", "safe")
	restorePanelDBRestoreHooks(t, func(string, ...string) error {
		t.Fatal("replayed plan touched the service")
		return nil
	}, func(string, time.Duration) error { return nil })
	for _, state := range []string{"failed", "success", "running"} {
		plan.StartupAuthorized = state == "running"
		writeTestRestorePlan(t, plan)
		status := PanelDBRestoreStatus{ID: plan.ID, Status: state, RequiresRecovery: state == "failed"}
		if err := writePanelDBRestoreJSON(plan.StatusPath, status); err != nil {
			t.Fatal(err)
		}
		if err := RunPanelDBRestorePlan(cfg, plan.PlanPath); err == nil {
			t.Fatal("replayed plan in state", state)
		}
		if _, err := os.Stat(plan.PlanPath); err != nil || ReadPanelDBRestoreStatus(cfg) != status ||
			readTestDBMarker(t, plan.DBPath) != "current" || readTestDBMarker(t, plan.SafeBackup) != "safe" {
			t.Fatal("replay changed restore evidence", state)
		}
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
	if err := writePanelDBRestoreJSON(plan.StatusPath, PanelDBRestoreStatus{ID: plan.ID, RequestID: plan.RequestID, Status: "running", UpdatedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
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
