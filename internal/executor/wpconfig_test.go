package executor

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestEnsureWPConfigCachePrefixesInsertBeforeStopMarker(t *testing.T) {
	content := "<?php\n/* Add any custom values between this line and the \"stop editing\" line. */\n\n/* That's all, stop editing! Happy publishing. */\n"

	updated, inserted := ensureWPConfigCachePrefixes(content, "example.com:")
	if !inserted {
		t.Fatal("expected cache prefixes to be inserted")
	}
	if !strings.Contains(updated, "define('WP_REDIS_PREFIX', 'example.com:');") {
		t.Fatalf("redis prefix missing from updated config:\n%s", updated)
	}
	if !strings.Contains(updated, "define('WP_CACHE_KEY_SALT', 'example.com:');") {
		t.Fatalf("cache key salt missing from updated config:\n%s", updated)
	}
	if strings.Index(updated, "WP_CACHE_KEY_SALT") > strings.Index(updated, "That's all, stop editing") {
		t.Fatalf("cache key salt should be before the stop editing marker:\n%s", updated)
	}
}

func TestGeneratedWPConfigPreservesIsolationWithoutForcingPluginSettings(t *testing.T) {
	dir := t.TempDir()
	if err := generateWPConfig(dir, "example.com", "db", "user", "password"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "wp-config.php"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if strings.Contains(content, "LITESPEED_CONF__") {
		t.Fatal("new sites must not override LiteSpeed Cache settings")
	}
	for _, required := range []string{
		"define('WP_CACHE', true);",
		"define('LSOC_PREFIX', 'example.com:');",
	} {
		if !strings.Contains(content, required) {
			t.Fatalf("wp-config.php missing %q", required)
		}
	}
}

func TestConfigureLiteSpeedObjectCacheReversibleUsesOfficialPluginConstants(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wp-config.php")
	before := "<?php\ndefine('WP_CACHE', false);\ndefine('LITESPEED_CONF__OBJECT', false);\n/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	rollback, err := ConfigureLiteSpeedObjectCacheReversible(dir, "Example.COM")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, expected := range []string{
		"define('WP_CACHE', true);",
		"define('LITESPEED_CONF__OBJECT', true);",
		"define('LITESPEED_CONF__OBJECT__KIND', true);",
		"define('LITESPEED_CONF__OBJECT__HOST', '127.0.0.1');",
		"define('LITESPEED_CONF__OBJECT__PORT', 6379);",
		"define('LSOC_PREFIX', 'example.com:');",
	} {
		if !strings.Contains(content, expected) {
			t.Fatalf("configured wp-config.php missing %q:\n%s", expected, content)
		}
	}
	if strings.Count(content, "LITESPEED_CONF__OBJECT'") != 1 {
		t.Fatalf("object cache constant duplicated:\n%s", content)
	}
	if err := rollback(); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != before {
		t.Fatalf("rollback did not restore exact config:\n%s", restored)
	}
}

func TestEnsureWPConfigCachePrefixesKeepExistingValues(t *testing.T) {
	content := "<?php\ndefine('LSOC_PREFIX', 'lsoc.example:');\ndefine('WP_REDIS_PREFIX', 'redis.example:');\ndefine('WP_CACHE_KEY_SALT', 'old.example:');\n/* That's all, stop editing! Happy publishing. */\n"

	updated, inserted := ensureWPConfigCachePrefixes(content, "new.example:")
	if inserted {
		t.Fatal("expected existing cache prefixes to be kept")
	}
	if !strings.Contains(updated, "redis.example:") {
		t.Fatalf("old redis prefix was not kept:\n%s", updated)
	}
	if !strings.Contains(updated, "old.example:") {
		t.Fatalf("old cache key salt was not kept:\n%s", updated)
	}
	if !strings.Contains(updated, "lsoc.example:") || strings.Count(updated, "LSOC_PREFIX") != 1 {
		t.Fatalf("old LiteSpeed object cache prefix was not kept:\n%s", updated)
	}
	if got := strings.Count(updated, "WP_REDIS_PREFIX"); got != 1 {
		t.Fatalf("expected one redis prefix definition, got %d:\n%s", got, updated)
	}
	if got := strings.Count(updated, "WP_CACHE_KEY_SALT"); got != 1 {
		t.Fatalf("expected one cache key salt definition, got %d:\n%s", got, updated)
	}
}

func TestGenerateWPTablePrefix(t *testing.T) {
	re := regexp.MustCompile(`^wp_[a-f0-9]{8}_$`)
	first := generateWPTablePrefix()
	second := generateWPTablePrefix()

	if !re.MatchString(first) {
		t.Fatalf("unexpected table prefix format: %q", first)
	}
	if first == second {
		t.Fatalf("expected random table prefixes, got %q twice", first)
	}
}

func TestExtractWPTablePrefix(t *testing.T) {
	prefix, ok := extractWPTablePrefix("<?php\n$table_prefix = 'wp_ab12cd34_';\n")
	if !ok {
		t.Fatal("expected table prefix to be detected")
	}
	if prefix != "wp_ab12cd34_" {
		t.Fatalf("unexpected table prefix: %q", prefix)
	}
}

func TestExtractWPTablePrefixWithoutTrailingUnderscore(t *testing.T) {
	prefix, ok := extractWPTablePrefix("<?php\n$table_prefix = 'wp_sadfasdfasf';\n")
	if !ok {
		t.Fatal("expected table prefix to be detected")
	}
	if prefix != "wp_sadfasdfasf" {
		t.Fatalf("unexpected table prefix: %q", prefix)
	}
	if !IsValidWPTablePrefix(prefix) {
		t.Fatalf("expected prefix %q to be valid", prefix)
	}
}

func TestFixWPConfigCredentialsKeepsTablePrefixVariableName(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "wp-config.php")
	content := "<?php\ndefine('DB_NAME', 'old_db');\ndefine('DB_USER', 'old_user');\n$table_prefix = 'wp_sadfasdfasf';\n/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(configPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	if err := FixWPConfigCredentials(dir, "example.com", "new_db", "new_user", "wp_"); err != nil {
		t.Fatal(err)
	}

	updatedBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(updatedBytes)
	if !strings.Contains(updated, "$table_prefix = 'wp_';") {
		t.Fatalf("table prefix variable was not preserved:\n%s", updated)
	}
	if strings.Contains(updated, "\n = 'wp_';") {
		t.Fatalf("table prefix variable name was dropped:\n%s", updated)
	}
}

func TestFixWPConfigCredentialsRepairsDroppedTablePrefixVariableName(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "wp-config.php")
	content := "<?php\ndefine('DB_NAME', 'old_db');\ndefine('DB_USER', 'old_user');\n/**\n * WordPress database table prefix.\n */\n = 'wp_sadfasdfasf';\n/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(configPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	if err := FixWPConfigCredentials(dir, "example.com", "new_db", "new_user", "wp_"); err != nil {
		t.Fatal(err)
	}

	updatedBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := string(updatedBytes)
	if !strings.Contains(updated, "$table_prefix = 'wp_';") {
		t.Fatalf("damaged table prefix assignment was not repaired:\n%s", updated)
	}
}

func TestFixWPConfigCredentialsRejectsSymlinkAndPreservesTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.php")
	original := "<?php\ndefine('DB_NAME', 'old');\ndefine('DB_USER', 'old');\n$table_prefix = 'wp_';\n"
	if err := os.WriteFile(target, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "wp-config.php")); err != nil {
		t.Fatal(err)
	}
	if err := FixWPConfigCredentials(dir, "example.com", "new", "new", "wp_"); err == nil {
		t.Fatal("expected symlink rejection")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != original {
		t.Fatalf("outside target changed: %q err=%v", got, err)
	}
}

func TestFixWPConfigCredentialsLintFailurePreservesOriginal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wp-config.php")
	original := "<?php\ndefine('DB_NAME', 'old');\ndefine('DB_USER', 'old');\n$table_prefix = 'wp_';\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	oldLint := lintManagedPHPFile
	lintManagedPHPFile = func(string) error { return fmt.Errorf("invalid php") }
	t.Cleanup(func() { lintManagedPHPFile = oldLint })
	if err := FixWPConfigCredentials(dir, "example.com", "new", "new", "wp_"); err == nil {
		t.Fatal("expected lint failure")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != original {
		t.Fatalf("original changed: %q err=%v", got, err)
	}
}

func TestManagedPHPDetectsParentChangedDuringLint(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "plugins")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "test.php")
	if err := os.WriteFile(path, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	old := lintManagedPHPFile
	t.Cleanup(func() { lintManagedPHPFile = old })
	lintManagedPHPFile = func(content string) error {
		if content != "<?php return;" {
			t.Fatal("different content was linted")
		}
		if err := os.Rename(dir, filepath.Join(root, "moved")); err != nil {
			t.Fatal(err)
		}
		return os.Mkdir(dir, 0755)
	}
	if err := writeManagedPHPFile(root, path, []byte("<?php return;"), 0644); err == nil {
		t.Fatal("published after the parent directory changed")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("published to new directory", err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "moved", "test.php")); err != nil || string(data) != "original" {
		t.Fatalf("original changed: %q %v", data, err)
	}
}

func TestCacheActivatorPreservesOtherMUPlugins(t *testing.T) {
	root := t.TempDir()
	mu := filepath.Join(root, "wp-content", "mu-plugins")
	if err := os.MkdirAll(mu, 0755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(mu, "independent.php")
	if err := os.WriteFile(other, []byte("existing"), 0640); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(other, 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLiteSpeedCacheActivator(root, current.Username); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := fileOwnerIDs(before)
	if err != nil {
		t.Fatal(err)
	}
	actualUID, actualGID, err := fileOwnerIDs(after)
	if err != nil || uid != actualUID || gid != actualGID || before.Mode() != after.Mode() || !os.SameFile(before, after) {
		t.Fatalf("unrelated MU plugin altered: %v", err)
	}
}
