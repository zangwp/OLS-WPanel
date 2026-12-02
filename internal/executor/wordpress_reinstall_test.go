package executor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

const reinstallFixtureWPConfig = `<?php
// A documentation example: define('DB_NAME', 'example_db');
/* $table_prefix = 'example_'; */
define('DB_NAME', 'site_db');
define('DB_USER', 'site_user');
define('DB_HOST', 'localhost');
// define('DB_PASSWORD', 'example-only');
define('DB_PASSWORD', 'test-password');
$table_prefix = 'actual_';
`

func TestLoadSiteBackupWebsiteUsesProductionSchemaAndRootedPrefix(t *testing.T) {
	oldDB := database.DB
	t.Cleanup(func() { database.DB = oldDB })
	if err := database.Open(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatal(err)
	}
	db := database.DB
	t.Cleanup(func() { _ = db.Close() })
	if err := database.RunMigrations(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "wp-config.php"), []byte(reinstallFixtureWPConfig), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := db.Exec(`INSERT INTO websites (name, domain, web_root, system_user, log_dir, db_name, db_user, lsphp_socket_path, ols_vhost_config_path)
VALUES ('test', 'example.com', ?, 'wp_site', '/logs/test', 'site_db', 'site_user', '/test.sock', '/test.conf')`, root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	site, err := loadSiteBackupWebsite(context.Background(), db, int(id))
	if err != nil || site.TablePrefix != "actual_" {
		t.Fatalf("got site=%+v, error=%v", site, err)
	}
	if err = validateSiteBackupWPConfig(site); err != nil {
		t.Fatal(err)
	}
}

func TestWordPressReinstallReadsConfirmedLiteralDatabaseConfiguration(t *testing.T) {
	for _, tt := range []struct {
		name, config string
		wantError    bool
	}{
		{"comments and live literals", reinstallFixtureWPConfig, false},
		{"database mismatch", strings.Replace(reinstallFixtureWPConfig, "'site_db'", "'other_db'", 1), true},
		{"remote database", strings.Replace(reinstallFixtureWPConfig, "'localhost'", "'remote.example.com'", 1), true},
		{"only commented password", strings.Replace(reinstallFixtureWPConfig, "define('DB_PASSWORD', 'test-password');", "", 1), true},
		{"duplicate password", reinstallFixtureWPConfig + "\ndefine('DB_PASSWORD', 'duplicate');", true},
		{"dynamic password", strings.Replace(reinstallFixtureWPConfig, "'test-password'", "getenv('WP_DB_PASSWORD')", 1), true},
		{"duplicate prefix", reinstallFixtureWPConfig + "\n$table_prefix = 'duplicate_';", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "wp-config.php"), []byte(tt.config), 0600); err != nil {
				t.Fatal(err)
			}
			site := &models.Website{SiteType: "wordpress", WebRoot: root, DBName: "site_db", DBUser: "site_user", TablePrefix: "actual_"}
			password, err := wordPressReinstallPassword(site)
			if (err != nil) != tt.wantError || err == nil && password != "test-password" {
				t.Fatalf("unexpected credential validation result: %v", err)
			}
		})
	}
}

func TestWordPressReinstallRequiresPrivilegesFromOneRecognizedSchemaGrant(t *testing.T) {
	site := &models.Website{DBName: "db_example_site", DBUser: "wp_example"}
	const escaped = "db\\_example\\_site"
	permissions := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "INDEX"}
	rows := func(schema string, items []string) string {
		return schema + "\t" + strings.Join(items, "\n"+schema+"\t")
	}
	for _, tt := range []struct {
		name, result string
		want         bool
	}{
		{"current literal schema grant", rows(escaped, permissions), true},
		{"legacy unescaped grant", rows(site.DBName, permissions), true},
		{"missing write privilege", rows(escaped, permissions[:7]), false},
		{"partial literal scope overrides legacy", rows(escaped, permissions[:7]) + "\n" + rows(site.DBName, permissions), false},
		{"unrelated schema", rows("db_other_site", permissions), false},
		{"no grant", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := "wp_example@localhost\tdb_example_site\n" + tt.result
			if got := wordPressReinstallGrantResultValid(site, result); got != tt.want {
				t.Fatalf("valid = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWordPressReinstallRetiresOnlySettledOperationRecords(t *testing.T) {
	f, _, _ := siteBackupPairedFixture(t)
	manifest := newSiteBackupManifest(f.site, wordpressReinstallOperation)
	for _, tt := range []struct {
		status                   models.WebsiteStatus
		phase                    string
		mounted, attention, want bool
	}{
		{models.StatusActive, "created", false, false, true},
		{models.StatusActive, "freeze_intent", false, false, true},
		{models.StatusBackupMaintenance, "freeze_intent", false, false, false},
		{models.StatusActive, wordpressReinstallResumingNew, false, false, true},
		{models.StatusPaused, wordpressReinstallResumingOld, false, false, true},
		{models.StatusBackupMaintenance, wordpressReinstallResumingNew, false, false, false},
		{models.StatusActive, wordpressReinstallClearIntent, false, false, false},
		{models.StatusActive, wordpressReinstallResumingNew, true, false, false},
		{models.StatusActive, wordpressReinstallResumingNew, false, true, false},
	} {
		if _, err := database.DB.Exec("UPDATE websites SET status=? WHERE id=?", tt.status, f.site.ID); err != nil {
			t.Fatal(err)
		}
		manifest.Phase = tt.phase
		manifest.ReadOnlyMount = tt.mounted
		manifest.RequiresAttention = tt.attention
		if got := wordPressReinstallRecordCanBeDiscarded(context.Background(), f.site, manifest); got != tt.want {
			t.Errorf("status %s, phase %s, mount %v, attention %v: got %v, want %v", tt.status, tt.phase, tt.mounted, tt.attention, got, tt.want)
		}
	}
}
