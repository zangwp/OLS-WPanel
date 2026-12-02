package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/zangwp/OLS-WPanel/internal/accountsecurity"
	"github.com/zangwp/OLS-WPanel/internal/sqlitefile"
)

func TestPersistAdminResetKeepsDatabaseAndConfigTogether(t *testing.T) {
	dir := t.TempDir()
	db, err := sqlitefile.Open(filepath.Join(dir, "panel.db"), "_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE admin_users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, updated_at TEXT);
		INSERT INTO admin_users VALUES(7,'old-user','old-hash','')`); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"admin":"invalid type"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := persistAdminReset(db, path, "web-hash", "basic-hash"); err == nil {
		t.Fatal("invalid config accepted")
	}
	checkDB := func(username, hash string) {
		t.Helper()
		var gotUser, gotHash string
		if err := db.QueryRow("SELECT username,password_hash FROM admin_users WHERE id=7").Scan(&gotUser, &gotHash); err != nil || username != gotUser || hash != gotHash {
			t.Fatalf("admin row = %s, %s, %v", gotUser, gotHash, err)
		}
	}
	checkDB("old-user", "old-hash")

	original := `{"admin":{"preserve":1},"basic_auth":{},"extra":"preserve"}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE gate(k TEXT PRIMARY KEY);
		CREATE TABLE gate_reference(k TEXT REFERENCES gate(k) DEFERRABLE INITIALLY DEFERRED);
		CREATE TRIGGER reject_commit AFTER UPDATE ON admin_users BEGIN INSERT INTO gate_reference VALUES('missing'); END`); err != nil {
		t.Fatal(err)
	}
	if err := persistAdminReset(db, path, "web-hash", "basic-hash"); err == nil {
		t.Fatal("database commit error ignored")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != original {
		t.Fatalf("configuration was not restored after commit error: %s, %v", data, err)
	}
	checkDB("old-user", "old-hash")
	if _, err := db.Exec("DROP TRIGGER reject_commit"); err != nil {
		t.Fatal(err)
	}
	if err := accountsecurity.InitAuditSchema(db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO account_security_preferences VALUES('old-user',0)"); err != nil {
		t.Fatal(err)
	}
	if err := persistAdminReset(db, path, "web-hash", "basic-hash"); err != nil {
		t.Fatal(err)
	}
	checkDB("wpadmin", "web-hash")
	var notifications bool
	if err := db.QueryRow("SELECT notifications_enabled FROM account_security_preferences WHERE username='wpadmin'").Scan(&notifications); err != nil || notifications {
		t.Fatalf("notification preference after account rename = %t, %v", notifications, err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Admin struct {
			Hash     string `json:"password_hash"`
			Preserve int
		}
		Basic struct {
			Hash     string `json:"password_hash"`
			Username string
		} `json:"basic_auth"`
		Extra string
	}
	if err := json.Unmarshal(data, &result); err != nil || result.Basic.Username != "wpadmin" || result.Basic.Hash != "basic-hash" || result.Admin.Hash != "web-hash" || result.Admin.Preserve != 1 || result.Extra != "preserve" {
		t.Fatalf("unexpected configuration after recovery: %s, %v", data, err)
	}
}
