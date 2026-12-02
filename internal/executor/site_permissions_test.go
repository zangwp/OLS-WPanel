package executor

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

func TestIsPathWithinRoot(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "wp-content")
	outside := t.TempDir()
	if err := os.MkdirAll(inside, 0755); err != nil {
		t.Fatal(err)
	}

	if !isPathWithinRoot(root, inside) {
		t.Fatal("inside path should be allowed")
	}
	if isPathWithinRoot(root, outside) {
		t.Fatal("outside path should be rejected")
	}
}

func TestApplyWPFileModsLockBlockAddsAndRemovesManagedBlock(t *testing.T) {
	content := "<?php\n" +
		"define('DB_NAME', 'wordpress');\n" +
		"/* That's all, stop editing! Happy publishing. */\n" +
		"require_once ABSPATH . 'wp-settings.php';\n"

	locked, err := applyWPFileModsLockBlock(content, true)
	if err != nil {
		t.Fatalf("apply lock: %v", err)
	}
	if !strings.Contains(locked, olsWPanelFileLockBegin) || !strings.Contains(locked, "define('DISALLOW_FILE_MODS', true);") || !strings.Contains(locked, "define('FS_METHOD', 'direct');") {
		t.Fatalf("managed lock block missing:\n%s", locked)
	}
	if strings.Index(locked, olsWPanelFileLockBegin) > strings.Index(locked, "/* That's all, stop editing!") {
		t.Fatal("managed lock block should be inserted before wp-config marker")
	}

	unlocked, err := applyWPFileModsLockBlock(locked, false)
	if err != nil {
		t.Fatalf("remove lock: %v", err)
	}
	if strings.Contains(unlocked, olsWPanelFileLockBegin) || strings.Contains(unlocked, "DISALLOW_FILE_MODS") {
		t.Fatalf("managed lock block was not removed:\n%s", unlocked)
	}
}

func TestApplyWPFileModsLockBlockAddsFSMethodForUserDefinedDisallow(t *testing.T) {
	content := "<?php\n" +
		"define('DISALLOW_FILE_MODS', true);\n"
	locked, err := applyWPFileModsLockBlock(content, true)
	if err != nil {
		t.Fatalf("apply lock: %v", err)
	}
	if strings.Count(locked, "define('DISALLOW_FILE_MODS', true);") != 1 {
		t.Fatalf("managed block should not add duplicate DISALLOW_FILE_MODS: %s", locked)
	}
	if !strings.Contains(locked, "define('FS_METHOD', 'direct');") {
		t.Fatalf("managed block should ensure FS_METHOD direct: %s", locked)
	}
}

func TestApplyWPFileModsLockBlockClearsManagedFSMethodOnUnlock(t *testing.T) {
	content := "<?php\n" +
		"define('DISALLOW_FILE_MODS', true);\n" +
		"define('FS_METHOD', 'ftp');\n" +
		"/* That's all, stop editing! Happy publishing. */\n"
	locked, err := applyWPFileModsLockBlock(content, true)
	if err != nil {
		t.Fatalf("apply lock: %v", err)
	}
	if !strings.Contains(locked, olsWPanelFileLockBegin) {
		t.Fatalf("managed block should be present while locked: %s", locked)
	}

	unlocked, err := applyWPFileModsLockBlock(locked, false)
	if err != nil {
		t.Fatalf("remove lock: %v", err)
	}
	if strings.Contains(unlocked, olsWPanelFileLockBegin) {
		t.Fatalf("managed block should be removed after unlock: %s", unlocked)
	}
	if strings.Contains(unlocked, "define('FS_METHOD', 'direct');") {
		t.Fatal("managed FS_METHOD direct should be removed after unlock")
	}
}

func TestApplyWPFileModsLockBlockRejectsExistingFalseConstant(t *testing.T) {
	content := "<?php\n" +
		"define('DISALLOW_FILE_MODS', false);\n" +
		"/* That's all, stop editing! Happy publishing. */\n"

	if _, err := applyWPFileModsLockBlock(content, true); err == nil {
		t.Fatal("apply lock error = nil, want rejection for existing false constant")
	}
}

func TestApplyWPFileModsLockBlockRejectsNonLiteralExistingConstant(t *testing.T) {
	content := "<?php\n" +
		"define('DISALLOW_FILE_MODS', WP_DEBUG);\n" +
		"/* That's all, stop editing! Happy publishing. */\n"

	if _, err := applyWPFileModsLockBlock(content, true); err == nil {
		t.Fatal("apply lock error = nil, want rejection for non-literal constant")
	}
}

func TestApplyWPFileModsLockBlockAcceptsCommentedTrueConstant(t *testing.T) {
	content := "<?php\n" +
		"define('DISALLOW_FILE_MODS', true); // managed by owner\n" +
		"/* That's all, stop editing! Happy publishing. */\n"

	locked, err := applyWPFileModsLockBlock(content, true)
	if err != nil {
		t.Fatalf("apply commented true lock: %v", err)
	}
	if strings.Count(locked, "DISALLOW_FILE_MODS") != 1 || !strings.Contains(locked, "define('FS_METHOD', 'direct');") {
		t.Fatalf("commented true constant was not preserved safely: %s", locked)
	}
}

func TestWPFileModsDefinitionClassificationIsStrict(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    wpFileModsDefinition
	}{
		{name: "literal true", content: "define('DISALLOW_FILE_MODS', true);\n", want: wpFileModsLiteralTrue},
		{name: "uppercase function", content: "DEFINE('DISALLOW_FILE_MODS', TRUE);\n", want: wpFileModsLiteralTrue},
		{name: "lowercase constant is distinct", content: "define('disallow_file_mods', true);\n", want: wpFileModsUndefined},
		{name: "false", content: "define('DISALLOW_FILE_MODS', false);\n", want: wpFileModsConflicting},
		{name: "variable", content: "define('DISALLOW_FILE_MODS', WP_DEBUG);\n", want: wpFileModsConflicting},
		{name: "nested expression", content: "define('DISALLOW_FILE_MODS', defined('WP_DEBUG'));\n", want: wpFileModsConflicting},
		{name: "duplicate true", content: "define('DISALLOW_FILE_MODS', true);\ndefine('DISALLOW_FILE_MODS', true);\n", want: wpFileModsConflicting},
		{name: "expression before true", content: "define('DISALLOW_FILE_MODS', WP_DEBUG);\ndefine('DISALLOW_FILE_MODS', true);\n", want: wpFileModsConflicting},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyWPFileModsDefinition(tt.content); got != tt.want {
				t.Fatalf("classification = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestApplyWPFileModsLockBlockRejectsDuplicateAndExpressionDefinitions(t *testing.T) {
	for _, content := range []string{
		"<?php\ndefine('DISALLOW_FILE_MODS', defined('WP_DEBUG'));\n",
		"<?php\ndefine('DISALLOW_FILE_MODS', true);\ndefine('DISALLOW_FILE_MODS', true);\n",
		"<?php\ndefine('DISALLOW_FILE_MODS', WP_DEBUG);\ndefine('DISALLOW_FILE_MODS', true);\n",
	} {
		if _, err := applyWPFileModsLockBlock(content, true); err == nil {
			t.Fatalf("expected conflicting definition to be rejected: %q", content)
		}
	}
}

func TestWPConfigHasUserFileModsLockIgnoresManagedBlock(t *testing.T) {
	webRoot := t.TempDir()
	configPath := filepath.Join(webRoot, "wp-config.php")
	managedOnly := "<?php\n" +
		olsWPanelFileLockBegin + "\n" +
		"define('DISALLOW_FILE_MODS', true);\n" +
		olsWPanelFileLockEnd + "\n" +
		"/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(configPath, []byte(managedOnly), 0600); err != nil {
		t.Fatal(err)
	}
	if wpConfigHasUserFileModsLock(webRoot) {
		t.Fatal("managed lock block should not be treated as a user lock")
	}

	userDefined := "<?php\n" +
		"define(\"DISALLOW_FILE_MODS\", true);\n" +
		"/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(configPath, []byte(userDefined), 0600); err != nil {
		t.Fatal(err)
	}
	if !wpConfigHasUserFileModsLock(webRoot) {
		t.Fatal("user-defined DISALLOW_FILE_MODS=true should be reported")
	}
	commented := "<?php\n" +
		"define('DISALLOW_FILE_MODS', true); // owner policy\n" +
		"/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(configPath, []byte(commented), 0600); err != nil {
		t.Fatal(err)
	}
	if !wpConfigHasUserFileModsLock(webRoot) {
		t.Fatal("commented user-defined DISALLOW_FILE_MODS=true should be reported")
	}
	for _, conflicting := range []string{
		"<?php\ndefine('DISALLOW_FILE_MODS', false);\n",
		"<?php\ndefine('DISALLOW_FILE_MODS', WP_DEBUG);\n",
		"<?php\ndefine('DISALLOW_FILE_MODS', defined('WP_DEBUG'));\n",
		"<?php\ndefine('DISALLOW_FILE_MODS', true);\ndefine('DISALLOW_FILE_MODS', true);\n",
	} {
		if err := os.WriteFile(configPath, []byte(conflicting), 0600); err != nil {
			t.Fatal(err)
		}
		if !wpConfigHasUserFileModsLock(webRoot) {
			t.Fatalf("conflicting DISALLOW_FILE_MODS should block an unlock: %q", conflicting)
		}
	}
	if err := os.WriteFile(configPath, []byte("<?php\ndefine('disallow_file_mods', true);\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if wpConfigHasUserFileModsLock(webRoot) {
		t.Fatal("differently cased PHP constant should not be treated as DISALLOW_FILE_MODS")
	}
}

func TestVerifySiteFileLockModeRejectsUnsupportedSiteAndCriticalSymlink(t *testing.T) {
	if err := VerifySiteFileLockMode(&models.Website{SiteType: "php"}, FileLockModeStrict); err == nil {
		t.Fatal("non-WordPress site accepted")
	}
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "wp-config.php")
	if err := os.WriteFile(target, []byte("<?php"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "wp-config.php")); err != nil {
		t.Fatal(err)
	}
	if err := VerifySiteFileLockMode(&models.Website{SiteType: "wordpress", WebRoot: root}, FileLockModeStrict); err == nil {
		t.Fatal("critical wp-config.php symlink accepted")
	}
}

func TestUnlockKeepsWPConfigPrivateWhenFileRepairStops(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux file ownership is required")
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroup(account.Username)
	if err != nil || group.Gid != account.Gid {
		t.Skip("test user requires a matching primary group")
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "wp-config.php")
	if err := os.WriteFile(cfg, []byte("<?php\n"), 0600); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(root, "z-file")
	if err := os.WriteFile(entry, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(entry, filepath.Join(root, "z-file-link")); err != nil {
		t.Fatal(err)
	}
	site := &models.Website{WebRoot: root, SystemUser: account.Username}
	if err := ApplySiteUnlockedPermissions(site); err == nil || !strings.Contains(err.Error(), "hard-linked file") {
		t.Fatalf("unlock did not stop at the hard-linked file: %v", err)
	}
	info, err := os.Stat(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private configuration mode = %o, want 0600", info.Mode().Perm())
	}
}

func TestFileLockPublishesWPConfigWithoutChangingOpenSnapshot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux file publication is required")
	}
	base := t.TempDir()
	const original = "<?php\n/* That's all, stop editing! Happy publishing. */\n"
	if err := os.WriteFile(filepath.Join(base, "wp-config.php"), []byte(original), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(base, "wp-config.php"), 0640); err != nil {
		t.Fatal(err)
	}
	root, err := openSitePermissionRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	snapshot, err := root.Open("wp-config.php")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err := setWPFileModsLock(root, true); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(snapshot); err != nil || string(data) != original {
		t.Fatalf("already-open configuration changed: %v", err)
	}
	updated, err := readRootedWPConfig(root)
	if err != nil || classifyWPFileModsDefinition(string(updated)) != wpFileModsLiteralTrue {
		t.Fatalf("configuration update not published: %v", err)
	}
	info, err := root.Stat("wp-config.php")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("configuration mode = %o, want 0640", info.Mode().Perm())
	}
}

func TestWPFileLockRuntimeWritablePathPolicy(t *testing.T) {
	root := t.TempDir()
	upload := filepath.Join(root, "wp-content", "uploads", "2026", "photo.jpg")
	cache := filepath.Join(root, "wp-content", "cache", "page.html")
	language := filepath.Join(root, "wp-content", "languages", "zh_CN.mo")
	wflog := filepath.Join(root, "wp-content", "wflogs", "rules.php.json")
	unknown := filepath.Join(root, "wp-content", "plugin-data", "state.json")

	for _, tt := range []struct {
		mode    string
		allowed []string
		blocked []string
	}{
		{FileLockModeLegacy, []string{upload, cache, language, wflog, unknown}, nil},
		{FileLockModeStandard, []string{upload, cache, wflog}, []string{language, unknown}},
		{FileLockModeStrict, []string{upload}, []string{cache, language, wflog, unknown}},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			for _, path := range tt.allowed {
				if !IsWPFileLockRuntimeWritablePath(tt.mode, root, path, false, false) {
					t.Fatalf("%s should be writable in %s mode", path, tt.mode)
				}
			}
			for _, path := range tt.blocked {
				if IsWPFileLockRuntimeWritablePath(tt.mode, root, path, false, false) {
					t.Fatalf("%s should be read-only in %s mode", path, tt.mode)
				}
			}
		})
	}

	for _, path := range []string{
		filepath.Join(root, "index.php"),
		filepath.Join(root, "wp-config.php"),
		filepath.Join(root, "wordfence-waf.php"),
		filepath.Join(root, "wp-content"),
		filepath.Join(root, "wp-content", "advanced-cache.php"),
		filepath.Join(root, "wp-content", ".user.ini"),
		filepath.Join(root, "wp-content", "cache", ".user.ini"),
		filepath.Join(root, "wp-content", "upgrade", "wordpress.zip"),
		filepath.Join(root, "wp-content", "upgrade", "update.php"),
		filepath.Join(root, "wp-content", "upgrade-temp-backup", "plugins", "plugin.zip"),
		filepath.Join(root, "wp-content", "uploads", "shell.php"),
		filepath.Join(root, "wp-content", "plugins", "plugin.php"),
		filepath.Join(root, "wp-content", "themes", "theme", "functions.php"),
		filepath.Join(root, "wp-content", "mu-plugins", "loader.php"),
	} {
		for _, mode := range []string{FileLockModeLegacy, FileLockModeStandard, FileLockModeStrict} {
			if IsWPFileLockRuntimeWritablePath(mode, root, path, false, false) {
				t.Fatalf("%s should be blocked in %s mode", path, mode)
			}
		}
	}

	if !IsWPFileLockRuntimeWritablePath(FileLockModeStrict, root, filepath.Join(root, "wp-content", "uploads", "shell.php"), false, true) {
		t.Fatal("runtime PHP cleanup should be allowed when explicitly requested")
	}
	if IsWPFileLockRuntimeWritablePath(FileLockModeLegacy, root, filepath.Join(root, "wp-content", "advanced-cache.php"), false, true) {
		t.Fatal("drop-in PHP should stay blocked even during cleanup")
	}
	if wpFileLockPermissionWritablePath(FileLockModeStandard, root, filepath.Join(root, "wp-content"), true) {
		t.Fatal("wp-content root should not be writable")
	}
	if !wpFileLockPermissionWritablePath(FileLockModeStandard, root, filepath.Join(root, "wp-content", "cache"), true) {
		t.Fatal("cache should be writable in standard mode")
	}
	if wpFileLockPermissionWritablePath(FileLockModeStrict, root, filepath.Join(root, "wp-content", "cache"), true) {
		t.Fatal("cache should be read-only in strict mode")
	}
	if wpFileLockPermissionWritablePath(FileLockModeLegacy, root, filepath.Join(root, "wp-content", "upgrade"), true) {
		t.Fatal("upgrade directory should stay locked")
	}
	if wpFileLockPermissionWritablePath(FileLockModeLegacy, root, filepath.Join(root, "wp-content", "upgrade-temp-backup"), true) {
		t.Fatal("upgrade-temp-backup directory should stay locked")
	}
}

func TestPreviewSiteFileLockUsesModePolicy(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"uploads", "cache", "languages", "wflogs", "plugin-data", "plugins"} {
		if err := os.MkdirAll(filepath.Join(root, "wp-content", dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "wp-content", "languages", "zh_CN.l10n.php"), []byte("<?php\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-content", "plugin-data", "drop.phtml"), []byte("<?php\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-content", "drop.php"), []byte("<?php\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-content", "plugins", "legit.php"), []byte("<?php\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(root, "wp-content", "plugins", "linked-code")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "wp-config.php"), []byte("<?php\n"), 0644); err != nil {
		t.Fatal(err)
	}
	site := &models.Website{WebRoot: root, SiteType: "wordpress"}

	standard, err := PreviewSiteFileLock(site, FileLockModeStandard)
	if err != nil {
		t.Fatalf("standard preview: %v", err)
	}
	if got := strings.Join(standard.WritableDirs, ","); got != "wp-content/cache,wp-content/uploads,wp-content/wflogs" {
		t.Fatalf("standard writable dirs = %q", got)
	}
	if got := strings.Join(standard.ExecutableFiles, ","); got != "wp-content/drop.php,wp-content/languages/zh_CN.l10n.php,wp-content/plugin-data/drop.phtml" {
		t.Fatalf("standard executable files = %q", got)
	}
	if !containsPreviewString(standard.ReadOnlyDirs, "wp-content/languages") || !containsPreviewString(standard.ReadOnlyDirs, "wp-content/plugin-data") {
		t.Fatalf("standard read-only dirs = %#v", standard.ReadOnlyDirs)
	}
	if runtime.GOOS != "windows" && !containsPreviewString(standard.SymlinkPaths, "wp-content/plugins/linked-code") {
		t.Fatalf("standard symlink paths = %#v", standard.SymlinkPaths)
	}

	strict, err := PreviewSiteFileLock(site, FileLockModeStrict)
	if err != nil {
		t.Fatalf("strict preview: %v", err)
	}
	if got := strings.Join(strict.WritableDirs, ","); got != "wp-content/uploads" {
		t.Fatalf("strict writable dirs = %q", got)
	}
	if !containsPreviewString(strict.ReadOnlyDirs, "wp-content/cache") || !containsPreviewString(strict.ReadOnlyDirs, "wp-content/wflogs") {
		t.Fatalf("strict read-only dirs = %#v", strict.ReadOnlyDirs)
	}
}

func TestExecuteSetFileLockMarksIncompleteApply(t *testing.T) {
	openTestDB(t)
	missingRoot := filepath.Join(t.TempDir(), "missing")
	if _, err := database.GetDB().Exec(`INSERT INTO websites
		(id, name, domain, status, system_user, web_root, log_dir, db_name, db_user, lsphp_socket_path, ols_vhost_config_path, site_type)
		VALUES (1, 'demo', 'example.com', 'active', 'wp_demo', ?, '/tmp/log', 'db', 'dbuser', '/tmp/php.conf', '/tmp/openlitespeed.conf', 'wordpress')`, missingRoot); err != nil {
		t.Fatalf("insert website: %v", err)
	}
	site := &models.Website{ID: 1, Domain: "example.com", WebRoot: missingRoot, SystemUser: "wp_demo", SiteType: "wordpress"}
	result := executeSetFileLock(&Task{Payload: &SetFileLockPayload{Site: site, Enabled: true, Mode: FileLockModeStandard}})
	if result.Success {
		t.Fatal("file lock should fail for a missing web root")
	}
	var enabled int
	var mode, status string
	if err := database.GetDB().QueryRow("SELECT file_lock_enabled, file_lock_mode, file_lock_apply_status FROM websites WHERE id = 1").Scan(&enabled, &mode, &status); err != nil {
		t.Fatalf("query website: %v", err)
	}
	if enabled != 0 || mode != "" || status != FileLockApplyStatusFailed {
		t.Fatalf("enabled/mode/status = %d/%q/%q, want 0/empty/failed", enabled, mode, status)
	}
}

func containsPreviewString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestApplyWPFileModsLockBlockFallbackForNonstandardWPConfig(t *testing.T) {
	content := "<?php\n" +
		"define('DB_NAME', 'wordpress');\n" +
		"define('DB_USER', 'admin');\n"
	locked, err := applyWPFileModsLockBlock(content, true)
	if err != nil {
		t.Fatalf("apply lock: %v", err)
	}
	if !strings.Contains(locked, olsWPanelFileLockBegin) {
		t.Fatal("managed lock block should be injected for nonstandard wp-config")
	}
	if !strings.Contains(locked, "define('DISALLOW_FILE_MODS', true);") {
		t.Fatalf("managed lock constant should be present: %s", locked)
	}
	if !strings.Contains(locked, "<?php") {
		t.Fatal("original PHP open tag should remain")
	}

	unlocked, err := applyWPFileModsLockBlock(locked, false)
	if err != nil {
		t.Fatalf("remove lock: %v", err)
	}
	if strings.Contains(unlocked, olsWPanelFileLockBegin) || strings.Contains(unlocked, "DISALLOW_FILE_MODS") {
		t.Fatalf("managed lock block should be removed: %s", unlocked)
	}

	configWithClose := "<?php\n" +
		"define('DB_NAME', 'wordpress');\n" +
		"?>\n"
	got := insertBeforeMarker(configWithClose, olsWPanelFileLockBegin+"\n"+"define('DISALLOW_FILE_MODS', true);\n"+olsWPanelFileLockEnd+"\n")
	if !strings.Contains(got, olsWPanelFileLockBegin) {
		t.Fatal("should inject before closing PHP tag when marker is missing")
	}
	if idxTag := strings.Index(got, olsWPanelFileLockBegin); idxTag >= strings.Index(got, "?>") {
		t.Fatal("managed block should be before ?> when inserted by fallback")
	}
}
