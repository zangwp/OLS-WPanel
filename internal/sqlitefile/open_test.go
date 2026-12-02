package sqlitefile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLiteralDatabaseName(t *testing.T) {
	name := "private #1 %2F.sqlite"
	if runtime.GOOS != "windows" {
		name = "private?mode=ro #1 %2F.sqlite"
	}
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	db, err := Open(path, "mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE fixture (id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("literal SQLite file: %v, %v", entries, err)
	}
	check, err := Open(path, ReadOnlyQuery)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	if _, err := check.Exec("INSERT INTO fixture VALUES (1)"); err == nil {
		t.Fatal("integrity-check connection allowed a write")
	}
}
