package database

import (
	"bufio"
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/filelock"
)

func setupPanelBackupTestDB(t *testing.T) (string, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE sample (value TEXT NOT NULL); INSERT INTO sample VALUES ('original')`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	previous := DB
	DB = db
	t.Cleanup(func() {
		_ = db.Close()
		DB = previous
	})
	return filepath.Join(dir, "backups"), db
}

func panelBackupSample(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var value string
	if err := db.QueryRow(`SELECT value FROM sample`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestBackupDatabaseSameSecondPreservesExistingValidSnapshot(t *testing.T) {
	dir, db := setupPanelBackupTestDB(t)
	now := time.Date(2026, 10, 10, 2, 30, 0, 0, time.Local)
	first, err := backupDatabaseAt(dir, now, syncBackupDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(first) != "panel_20261010_023000.db" {
		t.Fatalf("legacy filename = %q", filepath.Base(first))
	}
	before, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sample SET value = 'changed'`); err != nil {
		t.Fatal(err)
	}
	second, err := backupDatabaseAt(dir, now, syncBackupDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("same-second backup reused the existing filename")
	}
	after, err := os.ReadFile(first)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("existing backup changed or was removed: %v", err)
	}
	if got := panelBackupSample(t, first); got != "original" {
		t.Fatalf("old snapshot = %q", got)
	}
	if got := panelBackupSample(t, second); got != "changed" {
		t.Fatalf("new snapshot = %q", got)
	}
	for _, path := range []string{first, second} {
		if err := VerifyDBBackup(path); err != nil {
			t.Fatalf("snapshot integrity %q: %v", path, err)
		}
		if restored, err := RestoreDBBackupPath(dir, filepath.Base(path)); err != nil || restored != path {
			t.Fatalf("snapshot remains selectable: path=%q error=%v", restored, err)
		}
	}
	backups, err := ListDBBackups(dir)
	if err != nil || len(backups) != 2 {
		t.Fatalf("list = %#v, error = %v", backups, err)
	}
	if backups[0].Filename != filepath.Base(second) || backups[1].Filename != filepath.Base(first) {
		t.Fatalf("same-second ordering = %#v", backups)
	}
	for _, backup := range backups {
		if backup.CreatedAt != "2026-10-10 02:30:00" {
			t.Fatalf("legacy/new display timestamp = %q", backup.CreatedAt)
		}
	}
}

func TestBackupDatabaseRapidSameSecondSnapshotsRemainDistinctAndOrdered(t *testing.T) {
	dir, db := setupPanelBackupTestDB(t)
	now := time.Date(2026, 10, 10, 2, 30, 0, 0, time.Local)
	var paths []string
	for i := 0; i < 4; i++ {
		value := fmt.Sprintf("snapshot-%d", i)
		if _, err := db.Exec(`UPDATE sample SET value = ?`, value); err != nil {
			t.Fatal(err)
		}
		path, err := backupDatabaseAt(dir, now, syncBackupDirectory)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	for i, path := range paths {
		if got, want := panelBackupSample(t, path), fmt.Sprintf("snapshot-%d", i); got != want {
			t.Fatalf("snapshot %d overwritten: got %q, want %q", i, got, want)
		}
	}
	if removed := CleanupOldDBBackups(dir, 2); removed != 2 {
		t.Fatalf("retention removed %d backups, want 2", removed)
	}
	backups, err := ListDBBackups(dir)
	if err != nil || len(backups) != 2 {
		t.Fatalf("retained list = %#v, error = %v", backups, err)
	}
	for i, backup := range backups {
		if backup.Filename != filepath.Base(paths[3-i]) {
			t.Fatalf("retention kept wrong snapshot: %#v", backups)
		}
	}
}

func TestBackupAfterRetentionKeepsNewestSameSecondSnapshot(t *testing.T) {
	dir, db := setupPanelBackupTestDB(t)
	now := time.Now()
	const keep = 7
	var latest string
	for i := range keep + 3 {
		if _, err := db.Exec("UPDATE sample SET value = ?", fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
		var err error
		latest, err = backupDatabaseAt(dir, now, syncBackupDirectory)
		if err != nil {
			t.Fatal(err)
		}
		CleanupOldDBBackups(dir, keep)
	}
	backups, err := ListDBBackups(dir)
	if err != nil || len(backups) != keep || backups[0].Filename != filepath.Base(latest) {
		t.Fatalf("latest backup %q missing or out of order after retention: %+v; err=%v", latest, backups, err)
	}
	for i, backup := range backups {
		if got, want := panelBackupSample(t, filepath.Join(dir, backup.Filename)), fmt.Sprint(keep+2-i); got != want {
			t.Fatalf("backup %d contains %q, want %q", i, got, want)
		}
	}
}

func TestBackupRetentionAfterTimezoneChange(t *testing.T) {
	dir, _ := setupPanelBackupTestDB(t)
	before := time.Date(2026, 12, 2, 15, 0, 0, 0, time.FixedZone("UTC+8", 8*60*60))
	after := before.Add(time.Minute).UTC()
	for _, instant := range []time.Time{before, after} {
		name, err := backupDatabaseAt(dir, instant, syncBackupDirectory)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, instant, instant); err != nil {
			t.Fatal(err)
		}
	}
	CleanupOldDBBackups(dir, 1)
	backups, err := ListDBBackups(dir)
	if err != nil || len(backups) != 1 || backups[0].Filename != "panel_20261202_070100.db" {
		t.Fatalf("fresh backup lost after switching to UTC: %+v, %v", backups, err)
	}
}

func TestBackupDatabaseFailureOnlyCleansItsReservedFile(t *testing.T) {
	dir, db := setupPanelBackupTestDB(t)
	now := time.Date(2026, 10, 10, 2, 30, 0, 0, time.Local)
	snapshots := make(map[string][]byte)
	for i := 0; i < 2; i++ {
		path, err := backupDatabaseAt(dir, now, syncBackupDirectory)
		if err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		snapshots[path] = content
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if path, err := backupDatabaseAt(dir, now, syncBackupDirectory); err == nil || path != "" {
		t.Fatalf("closed database should fail: path=%q error=%v", path, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(snapshots)+1 {
		t.Fatalf("failed backup left a new file or removed an existing one: entries=%v error=%v", entries, err)
	}
	for path, before := range snapshots {
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("failed backup changed %q: %v", path, err)
		}
		if err := VerifyDBBackup(path); err != nil {
			t.Fatalf("existing snapshot is no longer valid: %v", err)
		}
	}
}

func TestBackupDirectorySyncFailurePreservesVerifiedCopies(t *testing.T) {
	dir, _ := setupPanelBackupTestDB(t)
	now := time.Now()
	old, err := backupDatabaseAt(dir, now, syncBackupDirectory)
	if err != nil {
		t.Fatal(err)
	}
	writeError := errors.New("directory writeback failed")
	result, err := backupDatabaseAt(dir, now, func(path string) error {
		if path == dir {
			return writeError
		}
		return syncBackupDirectory(path)
	})
	if result != "" || !errors.Is(err, writeError) {
		t.Fatalf("reported successful backup after sync failure: %q, %v", result, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("existing and newly linked snapshots should remain: %v, %v", entries, err)
	}
	for _, entry := range entries {
		if entry.Name() == backupStageLock {
			continue
		}
		if err := VerifyDBBackup(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if got := panelBackupSample(t, old); got != "original" {
		t.Fatalf("previous backup = %q", got)
	}
}

func TestPanelBackupReclaimsInterruptedSnapshot(t *testing.T) {
	const childDir = "OLS_WPANEL_TEST_BACKUP_CRASH_DIR"
	if dir := os.Getenv(childDir); dir != "" {
		var err error
		DB, err = sql.Open("sqlite", filepath.Join(filepath.Dir(dir), "source.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = backupDatabaseAt(dir, time.Now(), func(path string) error {
			if path == dir {
				fmt.Println("snapshot published")
				_, err := io.Copy(io.Discard, os.Stdin)
				return err
			}
			return syncBackupDirectory(path)
		})
		t.Fatalf("expected this process to be interrupted: %v", err)
	}
	dir, db := setupPanelBackupTestDB(t)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	untouched := []string{".panel-backup-12345678", ".ols-wpanel-snapshot-foreign.db"}
	for _, name := range untouched {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPanelBackupReclaimsInterruptedSnapshot$")
	cmd.Env = append(os.Environ(), childDir+"="+dir)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "snapshot published" {
		t.Fatalf("worker did not reach publication: %q %v", line, err)
	}
	lease, err := os.OpenFile(filepath.Join(dir, backupStageLock), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	locked, err := filelock.Exclusive(lease, false)
	lease.Close()
	if err != nil || locked {
		t.Fatalf("active snapshot was available to another writer: locked=%v err=%v", locked, err)
	}
	before, err := ListDBBackups(dir)
	if err != nil || len(before) != 1 {
		t.Fatalf("published backup: %v %v", before, err)
	}
	published := filepath.Join(dir, before[0].Filename)
	finalInfo, err := os.Stat(published)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := filepath.Glob(filepath.Join(dir, ".ols-wpanel-snapshot-*.db"))
	if err != nil {
		t.Fatal(err)
	}
	var retained string
	for _, path := range staged {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(finalInfo, info) {
			retained = path
		}
	}
	if retained == "" {
		t.Fatal("worker had no staged link at interruption point")
	}
	if _, err := db.Exec("UPDATE sample SET value='after retry'"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		path string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		path, err := BackupDatabase(dir)
		done <- result{path, err}
	}()
	select {
	case got := <-done:
		t.Fatalf("second backup finished while first worker held its reservation: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("snapshot worker was not interrupted")
	}
	var retry result
	select {
	case retry = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("backup did not resume after worker exit")
	}
	if retry.err != nil {
		t.Fatal(retry.err)
	}
	if _, err := os.Lstat(retained); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged link still present after retry: %v", err)
	}
	if panelBackupSample(t, retry.path) != "after retry" || panelBackupSample(t, published) != "original" {
		t.Fatal("retry changed the published backup or failed to generate a new snapshot")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2+len(untouched)+1 {
		t.Fatalf("unexpected files after retry: %v %v", entries, err)
	}
	for _, name := range untouched {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != "keep" {
			t.Fatalf("unrelated file changed: %s %q %v", name, got, err)
		}
	}
}

func TestPanelBackupReservationRetriesAfterShortWrite(t *testing.T) {
	dir, _ := setupPanelBackupTestDB(t)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := publishBackupStageReservation(dir, func(f *os.File) error {
		if _, err := io.WriteString(f, backupStageHeader+"123"); err != nil {
			return err
		}
		return io.ErrShortWrite
	}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write was accepted: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("published a partial reservation: %v %v", entries, err)
	}
	if _, err := BackupDatabase(dir); err != nil {
		t.Fatalf("could not retry after a short write: %v", err)
	}
	path := filepath.Join(dir, backupStageLock)
	const foreign = "unrecognized reservation\n"
	if err := os.WriteFile(path, []byte(foreign), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupDatabase(dir); err == nil {
		t.Fatal("accepted an unrecognized reservation")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != foreign {
		t.Fatalf("changed an unrecognized reservation: %q %v", got, err)
	}
}

func TestNewBackupDirectorySyncsParentsBeforePublication(t *testing.T) {
	dir, _ := setupPanelBackupTestDB(t)
	nested := filepath.Join(dir, "nested")
	var synced []string
	_, err := backupDatabaseAt(nested, time.Now(), func(path string) error {
		synced = append(synced, path)
		return syncBackupDirectory(path)
	})
	if err != nil || len(synced) != 4 || synced[0] != filepath.Dir(filepath.Dir(dir)) || synced[1] != filepath.Dir(dir) || synced[2] != dir || synced[3] != nested {
		t.Fatalf("synced %v, error %v", synced, err)
	}
}

func TestBackupRetriesUnsyncedDirectoryCreation(t *testing.T) {
	for _, failAtLeaf := range []bool{false, true} {
		t.Run(fmt.Sprintf("leaf=%t", failAtLeaf), func(t *testing.T) {
			dir, _ := setupPanelBackupTestDB(t)
			nested := filepath.Join(dir, "nested")
			parent := filepath.Dir(dir)
			if failAtLeaf {
				parent = dir
			}
			failure := errors.New("parent sync failed")
			reject := func(path string) error {
				if path == parent {
					return failure
				}
				return syncBackupDirectory(path)
			}
			for range 2 {
				if name, err := backupDatabaseAt(nested, time.Now(), reject); name != "" || !errors.Is(err, failure) {
					t.Fatalf("backup accepted after directory sync failure: %q, %v", name, err)
				}
			}
			if name, err := BackupDatabase(nested); name == "" || err != nil {
				t.Fatalf("backup not retried after storage recovered: %q, %v", name, err)
			}
		})
	}
}

func TestVerifyDBBackup(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel_valid.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec("CREATE TABLE sample (id INTEGER PRIMARY KEY, name TEXT)"); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := db.Exec("INSERT INTO sample (name) VALUES (?)", "ok"); err != nil {
		t.Fatalf("insert sample: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close sqlite: %v", err)
	}

	if err := VerifyDBBackup(dbPath); err != nil {
		t.Fatalf("VerifyDBBackup(valid) error = %v", err)
	}
	if err := VerifyPanelDBBackup(dbPath); err == nil {
		t.Fatal("a valid SQLite file without panel tables must not be restored")
	}
}

func TestVerifyDBBackupDoesNotCreateMissingFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	if err := VerifyPanelDBBackup(path); err == nil {
		t.Fatal("missing backup accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("verification changed the missing backup path: %v", err)
	}
}

func TestVerifyDBBackupRejectsInvalidSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel_bad.db")
	if err := os.WriteFile(path, []byte("not a sqlite database"), 0600); err != nil {
		t.Fatalf("write invalid db: %v", err)
	}

	if err := VerifyDBBackup(path); err == nil {
		t.Fatal("VerifyDBBackup(invalid) error = nil, want error")
	}
}

func TestRestoreDBBackupPathValidatesFilename(t *testing.T) {
	dir := t.TempDir()
	validName := "panel_20260107_023000.db"
	if err := os.WriteFile(filepath.Join(dir, validName), []byte("x"), 0600); err != nil {
		t.Fatalf("write valid backup: %v", err)
	}

	tests := []struct {
		name    string
		wantErr bool
	}{
		{name: validName, wantErr: false},
		{name: "panel_missing.db", wantErr: true},
		{name: "../" + validName, wantErr: true},
		{name: `..\` + validName, wantErr: true},
		{name: "evil.db", wantErr: true},
		{name: "panel_20260107_023000.txt", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := RestoreDBBackupPath(dir, tt.name)
			if (err != nil) != tt.wantErr {
				t.Fatalf("RestoreDBBackupPath(%q) error = %v, wantErr %v", tt.name, err, tt.wantErr)
			}
		})
	}
}

func TestDBBackupSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_version(version TEXT NOT NULL,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP); INSERT INTO schema_version(version) VALUES ('9.1.2')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	version, err := DBBackupSchemaVersion(path)
	if err != nil {
		t.Fatal(err)
	}
	if version != "9.1.2" {
		t.Fatalf("version = %q", version)
	}
}
