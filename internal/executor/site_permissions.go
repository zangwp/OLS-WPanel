package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

const (
	olsWPanelFileLockBegin = "// BEGIN OLS WPanel File Lock"
	olsWPanelFileLockEnd   = "// END OLS WPanel File Lock"

	FileLockModeLegacy   = "legacy"
	FileLockModeStandard = "standard"
	FileLockModeStrict   = "strict"

	FileLockApplyStatusReady    = "ready"
	FileLockApplyStatusApplying = "applying"
	FileLockApplyStatusFailed   = "failed"
)

var (
	disallowFileModsStartPattern = regexp.MustCompile(`(?m)^\s*(?i:define)\s*\(\s*['"]DISALLOW_FILE_MODS['"]\s*,`)
	disallowFileModsTruePattern  = regexp.MustCompile(`(?m)^\s*(?i:define)\s*\(\s*['"]DISALLOW_FILE_MODS['"]\s*,\s*(?i:true)\s*\)\s*;\s*(?:(?://|#)[^\r\n]*|/\*[^\r\n]*\*/\s*)?$`)
	fsMethodPattern              = regexp.MustCompile(`(?im)^\s*define\s*\(\s*['"]FS_METHOD['"]\s*,\s*[^)]+\)\s*;\s*$`)
)

type wpFileModsDefinition int

const (
	wpFileModsUndefined wpFileModsDefinition = iota
	wpFileModsLiteralTrue
	wpFileModsConflicting
)

func classifyWPFileModsDefinition(content string) wpFileModsDefinition {
	definitions := disallowFileModsStartPattern.FindAllStringIndex(content, -1)
	if len(definitions) == 0 {
		return wpFileModsUndefined
	}
	if len(definitions) != 1 || len(disallowFileModsTruePattern.FindAllStringIndex(content, -1)) != 1 {
		return wpFileModsConflicting
	}
	return wpFileModsLiteralTrue
}

var wpFileLockCodeDirs = map[string]struct{}{
	"mu-plugins": {},
	"plugins":    {},
	"themes":     {},
}

var wpFileLockLockedContentDirs = map[string]struct{}{
	"upgrade":             {},
	"upgrade-temp-backup": {},
}

var wpFileLockWritableContentDirs = map[string]map[string]struct{}{
	FileLockModeStandard: {
		"uploads": {},
		"cache":   {},
		"wflogs":  {},
	},
	FileLockModeStrict: {
		"uploads": {},
	},
}

var wpFileLockConfigNames = map[string]struct{}{
	".user.ini":         {},
	"php.ini":           {},
	"wordfence-waf.php": {},
	"wp-config.php":     {},
}

var wpFileLockKnownContentPHPFiles = map[string]struct{}{
	"advanced-cache.php": {},
	"db.php":             {},
	"index.php":          {},
	"object-cache.php":   {},
	"sunrise.php":        {},
}

type FileLockPreview struct {
	Mode            string   `json:"mode"`
	WritableDirs    []string `json:"writable_dirs"`
	ReadOnlyDirs    []string `json:"read_only_dirs"`
	ExecutableFiles []string `json:"executable_files"`
	SymlinkPaths    []string `json:"symlink_paths"`
	SensitiveFiles  []string `json:"sensitive_files"`
	Truncated       bool     `json:"truncated"`
}

func siteOwner(systemUser string) string {
	return systemUser + ":" + systemUser
}

func ensureSitePrimaryGroup(systemUser string) error {
	systemUser = strings.TrimSpace(systemUser)
	if systemUser == "" {
		return fmt.Errorf("system user is empty")
	}

	if _, err := executeCommand("getent", "group", systemUser); err != nil {
		if _, err := executeCommand("groupadd", "-r", systemUser); err != nil {
			if _, checkErr := executeCommand("getent", "group", systemUser); checkErr != nil {
				return fmt.Errorf("create site group %s: %w", systemUser, err)
			}
		}
	}
	if account, userErr := user.Lookup(systemUser); userErr == nil {
		if group, groupErr := user.LookupGroup(systemUser); groupErr == nil && account.Gid == group.Gid {
			return nil
		}
	}

	if _, err := executeCommand("usermod", "-g", systemUser, systemUser); err != nil {
		return fmt.Errorf("set primary group for %s: %w", systemUser, err)
	}
	return nil
}

func HardenSiteSensitivePermissions(domain, webRoot, systemUser string) error {
	if err := ensureSitePrimaryGroup(systemUser); err != nil {
		return err
	}

	if webRoot != "" {
		uid, gid, err := siteUserIDs(systemUser)
		if err != nil {
			return err
		}
		root, err := openSitePermissionRoot(webRoot)
		if err != nil {
			return err
		}
		defer root.Close()
		if err := walkSitePermissionTree(root, func(name string, d fs.DirEntry, f *os.File) error {
			if name == "wp-config.php" {
				if err := f.Chmod(0600); err != nil {
					return err
				}
			}
			return f.Chown(uid, gid)
		}); err != nil {
			return err
		}
	}

	return hardenSitePluginSecrets(domain, systemUser)
}

func hardenSitePluginSecrets(domain, systemUser string) error {
	if domain != "" {
		secretsDir := sitePluginSecretsDir(domain)
		if _, err := os.Stat(secretsDir); err == nil {
			if err := os.Chmod(secretsDir, 0700); err != nil {
				return err
			}
			cfgPath := sitePluginConfigPath(domain)
			if _, err := os.Stat(cfgPath); err == nil {
				if err := os.Chmod(cfgPath, 0600); err != nil {
					return err
				}
			}
			if _, err := executeCommand("chown", "-R", siteOwner(systemUser), secretsDir); err != nil {
				return err
			}
		}
	}

	return nil
}

func isPathWithinRoot(rootPath, targetPath string) bool {
	cleanExistingPath := func(path string) (string, error) {
		cleanPath := filepath.Clean(path)
		resolved, err := filepath.EvalSymlinks(cleanPath)
		if err == nil {
			return resolved, nil
		}
		if runtime.GOOS == "windows" {
			return filepath.Abs(cleanPath)
		}
		return "", err
	}

	root, err := cleanExistingPath(rootPath)
	if err != nil {
		return false
	}
	target, err := cleanExistingPath(targetPath)
	if err != nil {
		return false
	}
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	if runtime.GOOS == "windows" {
		root = strings.ToLower(root)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func IsWPExecutableFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".php", ".phtml", ".phar":
		return true
	default:
		return len(ext) == len(".php0") && strings.HasPrefix(ext, ".php") && ext[4] >= '0' && ext[4] <= '9'
	}
}

func NormalizeFileLockMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case FileLockModeLegacy, FileLockModeStandard, FileLockModeStrict:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid file lock mode")
	}
}

func EffectiveFileLockMode(site *models.Website) string {
	if site == nil || !site.FileLockEnabled {
		return ""
	}
	mode, err := NormalizeFileLockMode(site.FileLockMode)
	if err != nil {
		// Sites locked before modes existed keep the historical compatibility policy.
		return FileLockModeLegacy
	}
	return mode
}

func FileLockWritableContentDirs(mode string) ([]string, error) {
	mode, err := NormalizeFileLockMode(mode)
	if err != nil {
		return nil, err
	}
	if mode == FileLockModeLegacy {
		return []string{"uploads", "cache", "languages", "wflogs"}, nil
	}
	dirs := make([]string, 0, len(wpFileLockWritableContentDirs[mode]))
	for dir := range wpFileLockWritableContentDirs[mode] {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs, nil
}

func FileLockSecurityScanContentDirs(mode, webRoot string) ([]string, error) {
	mode, err := NormalizeFileLockMode(mode)
	if err != nil {
		return nil, err
	}
	if mode == FileLockModeLegacy {
		entries, readErr := os.ReadDir(filepath.Join(webRoot, "wp-content"))
		if readErr != nil {
			return nil, readErr
		}
		dirs := make([]string, 0, len(entries))
		for _, entry := range entries {
			if entry.IsDir() && entry.Type()&os.ModeSymlink == 0 && wpFileLockContentDirWritable(mode, entry.Name()) {
				dirs = append(dirs, entry.Name())
			}
		}
		sort.Strings(dirs)
		return dirs, nil
	}
	dirs, err := FileLockWritableContentDirs(mode)
	if err != nil {
		return nil, err
	}
	// Known runtime directories remain scanned even when a mode makes them read-only.
	// A post-lock executable there signals permission drift or a privileged write.
	seen := make(map[string]struct{}, len(dirs)+4)
	for _, dir := range dirs {
		seen[dir] = struct{}{}
	}
	for _, dir := range []string{"uploads", "cache", "languages", "wflogs", "upgrade", "upgrade-temp-backup"} {
		if _, ok := seen[dir]; !ok {
			dirs = append(dirs, dir)
			seen[dir] = struct{}{}
		}
	}
	sort.Strings(dirs)
	return dirs, nil
}

func IsWPFileLockRuntimeWritablePath(mode, webRoot, targetPath string, isDir, allowExecutableCleanup bool) bool {
	relParts, ok := wpFileLockRelParts(webRoot, targetPath)
	if !ok || len(relParts) < 3 || relParts[0] != "wp-content" {
		return false
	}
	if !wpFileLockContentDirWritable(mode, relParts[1]) {
		return false
	}
	if wpFileLockSensitiveConfigName(relParts, targetPath) {
		return false
	}
	if !isDir && IsWPExecutableFile(targetPath) {
		return allowExecutableCleanup && len(relParts) >= 3
	}
	return true
}

func wpFileLockPermissionWritablePath(mode, webRoot, targetPath string, isDir bool) bool {
	relParts, ok := wpFileLockRelParts(webRoot, targetPath)
	if !ok || len(relParts) == 0 {
		return false
	}
	if len(relParts) == 2 && relParts[0] == "wp-content" && isDir {
		return wpFileLockContentDirWritable(mode, relParts[1])
	}
	return IsWPFileLockRuntimeWritablePath(mode, webRoot, targetPath, isDir, false)
}

func wpFileLockContentDirWritable(mode, dir string) bool {
	mode, err := NormalizeFileLockMode(mode)
	if err != nil {
		return false
	}
	dir = strings.ToLower(strings.TrimSpace(dir))
	if _, locked := wpFileLockCodeDirs[dir]; locked {
		return false
	}
	if _, locked := wpFileLockLockedContentDirs[dir]; locked {
		return false
	}
	if dir == ".htaccess" {
		return false
	}
	if _, locked := wpFileLockConfigNames[dir]; locked {
		return false
	}
	if mode == FileLockModeLegacy {
		return dir != ""
	}
	_, writable := wpFileLockWritableContentDirs[mode][dir]
	return writable
}

func wpFileLockSensitiveConfigName(relParts []string, targetPath string) bool {
	base := strings.ToLower(filepath.Base(targetPath))
	if base == ".htaccess" {
		return len(relParts) <= 2
	}
	_, locked := wpFileLockConfigNames[base]
	return locked
}

func wpFileLockRelParts(webRoot, targetPath string) ([]string, bool) {
	root := filepath.Clean(webRoot)
	target := filepath.Clean(targetPath)
	if runtime.GOOS == "windows" {
		root = strings.ToLower(root)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) == 0 || parts[0] == "." || parts[0] == "" {
		return nil, false
	}
	return parts, true
}

func PreviewSiteFileLock(site *models.Website, mode string) (FileLockPreview, error) {
	if site == nil {
		return FileLockPreview{}, fmt.Errorf("site is nil")
	}
	mode, err := NormalizeFileLockMode(mode)
	if err != nil || mode == FileLockModeLegacy {
		return FileLockPreview{}, fmt.Errorf("invalid preview mode")
	}
	webRoot, err := safeSiteWebRoot(site.WebRoot)
	if err != nil {
		return FileLockPreview{}, err
	}

	preview := FileLockPreview{Mode: mode}
	writableDirs, err := FileLockWritableContentDirs(mode)
	if err != nil {
		return FileLockPreview{}, err
	}
	for _, dir := range writableDirs {
		preview.WritableDirs = append(preview.WritableDirs, filepath.ToSlash(filepath.Join("wp-content", dir)))
	}

	contentRoot := filepath.Join(webRoot, "wp-content")
	entries, err := os.ReadDir(contentRoot)
	if err != nil {
		return FileLockPreview{}, err
	}
	const maxPreviewEntries = 20000
	const maxPreviewFindings = 200
	visited := 0
	codeRoots := make([]string, 0, len(wpFileLockCodeDirs))
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			preview.SymlinkPaths = append(preview.SymlinkPaths, filepath.ToSlash(filepath.Join("wp-content", entry.Name())))
			if len(preview.ExecutableFiles)+len(preview.SymlinkPaths) >= maxPreviewFindings {
				preview.Truncated = true
				break
			}
			continue
		}
		if !entry.IsDir() {
			name := strings.ToLower(entry.Name())
			if IsWPExecutableFile(entry.Name()) {
				if _, known := wpFileLockKnownContentPHPFiles[name]; !known {
					preview.ExecutableFiles = append(preview.ExecutableFiles, filepath.ToSlash(filepath.Join("wp-content", entry.Name())))
				}
			}
			continue
		}
		name := strings.ToLower(entry.Name())
		if !wpFileLockContentDirWritable(mode, name) {
			preview.ReadOnlyDirs = append(preview.ReadOnlyDirs, filepath.ToSlash(filepath.Join("wp-content", entry.Name())))
		}
		if _, codeDir := wpFileLockCodeDirs[name]; codeDir {
			codeRoots = append(codeRoots, filepath.Join(contentRoot, entry.Name()))
			continue
		}
		root := filepath.Join(contentRoot, entry.Name())
		walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			visited++
			if visited > maxPreviewEntries || len(preview.ExecutableFiles)+len(preview.SymlinkPaths) >= maxPreviewFindings {
				preview.Truncated = true
				return filepath.SkipAll
			}
			if d.Type()&os.ModeSymlink != 0 {
				rel, relErr := filepath.Rel(webRoot, path)
				if relErr == nil {
					preview.SymlinkPaths = append(preview.SymlinkPaths, filepath.ToSlash(rel))
				}
				return nil
			}
			if d.IsDir() || !IsWPExecutableFile(path) {
				return nil
			}
			rel, relErr := filepath.Rel(webRoot, path)
			if relErr == nil {
				preview.ExecutableFiles = append(preview.ExecutableFiles, filepath.ToSlash(rel))
			}
			return nil
		})
		if walkErr != nil {
			return FileLockPreview{}, walkErr
		}
		if preview.Truncated {
			break
		}
	}
	if !preview.Truncated {
		for _, root := range codeRoots {
			walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				visited++
				if visited > maxPreviewEntries || len(preview.ExecutableFiles)+len(preview.SymlinkPaths) >= maxPreviewFindings {
					preview.Truncated = true
					return filepath.SkipAll
				}
				if d.Type()&os.ModeSymlink == 0 {
					return nil
				}
				rel, relErr := filepath.Rel(webRoot, path)
				if relErr == nil {
					preview.SymlinkPaths = append(preview.SymlinkPaths, filepath.ToSlash(rel))
				}
				return nil
			})
			if walkErr != nil {
				return FileLockPreview{}, walkErr
			}
			if preview.Truncated {
				break
			}
		}
	}

	for _, rel := range []string{
		"wp-config.php", ".user.ini", "php.ini", "wordfence-waf.php",
		filepath.Join("wp-content", "advanced-cache.php"),
		filepath.Join("wp-content", "object-cache.php"),
		filepath.Join("wp-content", "db.php"),
		filepath.Join("wp-content", "sunrise.php"),
	} {
		path := filepath.Join(webRoot, rel)
		if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink == 0 {
			preview.SensitiveFiles = append(preview.SensitiveFiles, filepath.ToSlash(rel))
		}
	}
	sort.Strings(preview.ReadOnlyDirs)
	sort.Strings(preview.ExecutableFiles)
	sort.Strings(preview.SymlinkPaths)
	sort.Strings(preview.SensitiveFiles)
	return preview, nil
}

func executeSetFileLock(task *Task) TaskResult {
	payload, ok := task.Payload.(*SetFileLockPayload)
	if !ok || payload.Site == nil {
		return TaskResult{Success: false, Message: "任务参数类型错误"}
	}
	site := payload.Site
	if site.SiteType != "" && site.SiteType != "wordpress" {
		return TaskResult{Success: false, Message: "只有 WordPress 站点支持文件锁定"}
	}
	if payload.Enabled {
		if blocked, err := database.IsAIDevelopmentAccessBlocking(context.Background(), database.GetDB(), int64(site.ID)); err != nil {
			return TaskResult{Success: false, Message: "检查 AI 开发授权失败"}
		} else if blocked {
			return TaskResult{Success: false, Message: "该网站已开启 AI 开发访问，请先关闭授权"}
		}
	}
	if !TryAcquireSiteOpLock(site.ID, "file_lock") {
		return TaskResult{Success: false, Message: "网站维护窗口或操作尚未结束，请先重新锁定"}
	}
	defer ReleaseSiteOpLock(site.ID)
	if _, err := database.GetDB().Exec(
		"UPDATE websites SET file_lock_apply_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
		FileLockApplyStatusApplying, site.ID,
	); err != nil {
		return taskFailure("准备文件锁定设置失败", err)
	}

	var err error
	mode := ""
	if payload.Enabled {
		mode, err = NormalizeFileLockMode(payload.Mode)
		if err == nil {
			err = ApplySiteFileLockMode(site, mode)
		}
		if err == nil {
			err = VerifySiteFileLockMode(site, mode)
		}
	} else {
		err = ApplySiteUnlockedPermissions(site)
	}
	if err != nil {
		if _, statusErr := database.GetDB().Exec(
			"UPDATE websites SET file_lock_apply_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
			FileLockApplyStatusFailed, site.ID,
		); statusErr != nil {
			log.Printf("记录文件锁定权限应用失败状态 site=%d: %v", site.ID, statusErr)
		}
		return taskFailure("文件锁定设置失败", err)
	}

	enabled := 0
	lockEnabledAt := ""
	applyStatus := ""
	message := "文件锁定已关闭"
	if payload.Enabled {
		enabled = 1
		lockEnabledAt = formatEventTime(time.Now())
		applyStatus = FileLockApplyStatusReady
		message = "文件锁定已开启"
	} else if wpConfigHasUserFileModsLock(site.WebRoot) {
		message = "文件锁定已关闭，但 wp-config.php 中仍存在用户自定义 DISALLOW_FILE_MODS=true，WordPress 后台文件修改仍会被禁止"
	}
	if _, err := database.GetDB().Exec(
		"UPDATE websites SET file_lock_enabled = ?, file_lock_enabled_at = ?, file_lock_mode = ?, file_lock_apply_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
		enabled, lockEnabledAt, mode, applyStatus, site.ID,
	); err != nil {
		return taskFailure("保存文件锁定状态失败", err)
	}
	site.FileLockEnabled = payload.Enabled
	site.FileLockMode = mode
	site.FileLockApplyStatus = applyStatus
	if payload.Enabled {
		refreshWPCodeIntegrityBaselineBestEffort(site.ID, "启用文件锁成功")
	} else {
		if baselineErr := RemoveWPCodeIntegrityBaseline(site.ID); baselineErr != nil {
			log.Printf("关闭文件锁后清理代码完整性基线失败 site=%d: %v", site.ID, baselineErr)
		}
	}

	return TaskResult{Success: true, Message: message, Data: map[string]interface{}{
		"file_lock_enabled":      payload.Enabled,
		"file_lock_mode":         mode,
		"file_lock_apply_status": site.FileLockApplyStatus,
	}}
}

func ApplySiteFileLock(site *models.Website) error {
	mode := EffectiveFileLockMode(site)
	if mode == "" {
		mode = FileLockModeLegacy
	}
	return ApplySiteFileLockMode(site, mode)
}

func ApplySiteFileLockMode(site *models.Website, mode string) error {
	if site == nil {
		return fmt.Errorf("site is nil")
	}
	if site.SiteType != "" && site.SiteType != "wordpress" {
		return fmt.Errorf("only WordPress sites support file lock")
	}
	mode, err := NormalizeFileLockMode(mode)
	if err != nil {
		return err
	}
	root, err := openSitePermissionRoot(site.WebRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	webRoot := root.Name()
	systemUser := strings.TrimSpace(site.SystemUser)
	if systemUser == "" {
		return fmt.Errorf("system user is empty")
	}
	if err := ensureSitePrimaryGroup(systemUser); err != nil {
		return err
	}
	uid, gid, err := siteUserIDs(systemUser)
	if err != nil {
		return err
	}

	if err := rejectRootedWPFileLockSymlinks(root); err != nil {
		return err
	}
	if err := setWPFileModsLock(root, true); err != nil {
		return err
	}
	writableDirs, err := FileLockWritableContentDirs(mode)
	if err != nil {
		return err
	}
	for _, dir := range writableDirs {
		if err := root.MkdirAll(filepath.Join("wp-content", dir), 0755); err != nil {
			return err
		}
	}

	return walkSitePermissionTree(root, func(name string, d fs.DirEntry, f *os.File) error {
		path := filepath.Join(webRoot, name)
		if wpFileLockPermissionWritablePath(mode, webRoot, path, d.IsDir()) {
			return applyOpenedOwnerMode(f, uid, gid, modeForWritablePath(d))
		}
		mode := os.FileMode(0444)
		if d.IsDir() {
			mode = 0555
		}
		if name == "wp-config.php" {
			mode = 0440
		}
		return applyOpenedOwnerMode(f, 0, gid, mode)
	})
}

func rejectRootedWPFileLockSymlinks(root *os.Root) error {
	for _, name := range []string{
		"wp-config.php", ".user.ini", ".htaccess", "php.ini", "wordfence-waf.php",
		"wp-admin", "wp-includes", "wp-content", "wp-content/plugins",
		"wp-content/themes", "wp-content/mu-plugins",
	} {
		info, err := root.Lstat(filepath.FromSlash(name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must not be a symlink", name)
		}
	}
	return nil
}

// VerifySiteFileLockMode checks the same ownership and mode policy applied by
// ApplySiteFileLockMode. It is intended for the end of a lock transition, not
// for routine status polling, because it traverses the complete site tree.
func VerifySiteFileLockMode(site *models.Website, mode string) error {
	if site == nil {
		return fmt.Errorf("site is nil")
	}
	if site.SiteType != "" && site.SiteType != "wordpress" {
		return fmt.Errorf("only WordPress sites support file locking")
	}
	root, err := openSitePermissionRoot(site.WebRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	webRoot := root.Name()
	mode, err = NormalizeFileLockMode(mode)
	if err != nil || mode == FileLockModeLegacy {
		return fmt.Errorf("invalid verifiable file lock mode")
	}
	if err := rejectRootedWPFileLockSymlinks(root); err != nil {
		return err
	}
	uid, gid, err := siteUserIDs(strings.TrimSpace(site.SystemUser))
	if err != nil {
		return err
	}
	config, err := readRootedWPConfig(root)
	if err != nil {
		return err
	}
	if classifyWPFileModsDefinition(string(config)) != wpFileModsLiteralTrue {
		return fmt.Errorf("DISALLOW_FILE_MODS is not enabled")
	}
	return fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		name := filepath.FromSlash(path)
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		path = filepath.Join(webRoot, name)
		wantUID, wantGID := 0, gid
		wantMode := os.FileMode(0444)
		if wpFileLockPermissionWritablePath(mode, webRoot, path, d.IsDir()) {
			wantUID = uid
			wantMode = modeForWritablePath(d)
		} else if d.IsDir() {
			wantMode = 0555
		} else if name == "wp-config.php" {
			wantMode = 0440
		}
		gotUID, gotGID, err := fileOwnerIDs(info)
		if err != nil {
			return err
		}
		if gotUID != wantUID || gotGID != wantGID || info.Mode().Perm() != wantMode {
			return fmt.Errorf("file lock verification failed at %s", path)
		}
		return nil
	})
}

func ApplySiteUnlockedPermissions(site *models.Website) error {
	if site == nil {
		return fmt.Errorf("site is nil")
	}
	_, _, err := resetSiteFilePermissions(site, true)
	return err
}

func RepairSiteFilePermissions(site *models.Website) (int, int, error) {
	return resetSiteFilePermissions(site, false)
}

func resetSiteFilePermissions(site *models.Website, unlock bool) (int, int, error) {
	root, err := openSitePermissionRoot(site.WebRoot)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()
	systemUser := strings.TrimSpace(site.SystemUser)
	if err := ensureSitePrimaryGroup(systemUser); err != nil {
		return 0, 0, err
	}
	uid, gid, err := siteUserIDs(systemUser)
	if err != nil {
		return 0, 0, err
	}
	if unlock {
		if err := setWPFileModsLock(root, false); err != nil {
			return 0, 0, err
		}
	}
	var dirCount, fileCount int
	if err := walkSitePermissionTree(root, func(name string, d fs.DirEntry, f *os.File) error {
		mode := modeForWritablePath(d)
		if name == "wp-config.php" {
			mode = 0600
		}
		if err := applyOpenedOwnerMode(f, uid, gid, mode); err != nil {
			return err
		}
		if d.IsDir() {
			dirCount++
		} else {
			fileCount++
		}
		return nil
	}); err != nil {
		return dirCount, fileCount, err
	}
	return dirCount, fileCount, hardenSitePluginSecrets(site.Domain, systemUser)
}

func walkSitePermissionTree(root *os.Root, apply func(string, fs.DirEntry, *os.File) error) error {
	return fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := filepath.FromSlash(path)
		if !d.IsDir() && !d.Type().IsRegular() {
			if name == "wp-config.php" {
				return fmt.Errorf("unexpected file type: %s", name)
			}
			return nil
		}
		f, err := openSitePermissionFile(root, name, os.O_RDONLY)
		if err != nil {
			return err
		}
		return errors.Join(apply(name, d, f), f.Close())
	})
}

func openSitePermissionRoot(webRoot string) (*os.Root, error) {
	path, err := safeSiteWebRoot(webRoot)
	if err != nil {
		return nil, err
	}
	if path != filepath.Clean(strings.TrimSpace(webRoot)) {
		return nil, fmt.Errorf("website root contains symbolic links")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("web root is not a directory")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, fmt.Errorf("web root changed while opening")
	}
	return root, nil
}

func safeSiteWebRoot(webRoot string) (string, error) {
	webRoot = filepath.Clean(strings.TrimSpace(webRoot))
	if webRoot == "" || webRoot == "." || webRoot == string(filepath.Separator) {
		return "", fmt.Errorf("web root is unsafe")
	}
	resolved, err := filepath.EvalSymlinks(webRoot)
	if err != nil {
		return "", err
	}
	resolved = filepath.Clean(resolved)
	if resolved == "" || resolved == "." || resolved == string(filepath.Separator) {
		return "", fmt.Errorf("web root is unsafe")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("web root is not a directory")
	}
	return resolved, nil
}

func siteUserIDs(systemUser string) (int, int, error) {
	u, err := user.Lookup(systemUser)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

// SiteFileOwnership resolves the site account once for operations that assign
// ownership through file descriptors.
func SiteFileOwnership(systemUser string) (func(*os.File) error, error) {
	uid, gid, err := siteUserIDs(strings.TrimSpace(systemUser))
	if err != nil {
		return nil, err
	}
	return func(file *os.File) error { return file.Chown(uid, gid) }, nil
}

func modeForWritablePath(d fs.DirEntry) os.FileMode {
	if d.IsDir() {
		return 0755
	}
	return 0644
}

func applyOwnerMode(path string, uid, gid int, mode os.FileMode) error {
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func applyOpenedOwnerMode(file *os.File, uid, gid int, mode os.FileMode) error {
	if err := file.Chown(uid, gid); err != nil {
		return err
	}
	return file.Chmod(mode)
}

func rejectSymlinkPath(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", path)
	}
	return nil
}

func setWPFileModsLock(root *os.Root, enabled bool) error {
	const name = "wp-config.php"
	file, err := openSitePermissionFile(root, name, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	data, err := readWPConfig(file)
	if err != nil {
		return err
	}
	content := string(data)
	next, err := applyWPFileModsLockBlock(content, enabled)
	if err != nil {
		return err
	}
	if next == content {
		return nil
	}
	uid, gid, err := fileOwnerIDs(info)
	if err != nil {
		return err
	}
	return PublishRootFile(root, name, true, func(staged *os.File) error {
		if _, err := staged.WriteString(next); err != nil {
			return err
		}
		return applyOpenedOwnerMode(staged, uid, gid, info.Mode().Perm())
	}, func() error {
		current, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !os.SameFile(info, current) || info.Size() != current.Size() || !info.ModTime().Equal(current.ModTime()) || sitePermissionHasMultipleLinks(current) {
			return fmt.Errorf("wp-config.php changed before file lock update")
		}
		return nil
	})
}

func openSitePermissionFile(root *os.Root, name string, flags int) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && (name == "wp-config.php" || !info.IsDir()) {
		return nil, fmt.Errorf("unexpected file type: %s", name)
	}
	f, err := root.OpenFile(name, flags|sitePermissionOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("file changed while opening: %s", name)
	}
	if opened.Mode().IsRegular() && sitePermissionHasMultipleLinks(opened) {
		f.Close()
		return nil, fmt.Errorf("refusing to change permissions of hard-linked file: %s", name)
	}
	return f, nil
}

func wpConfigHasUserFileModsLock(webRoot string) bool {
	data, err := readSiteWPConfig(webRoot)
	if err != nil {
		return false
	}
	content := removeOLSWPanelFileLockBlock(string(data))
	return classifyWPFileModsDefinition(content) != wpFileModsUndefined
}

func readSiteWPConfig(webRoot string) ([]byte, error) {
	root, err := openSitePermissionRoot(webRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRootedWPConfig(root)
}

func readRootedWPConfig(root *os.Root) ([]byte, error) {
	file, err := openSitePermissionFile(root, "wp-config.php", os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readWPConfig(file)
}

func readWPConfig(file io.Reader) ([]byte, error) {
	const maxBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("wp-config.php exceeds the maximum supported size")
	}
	return data, nil
}

func applyWPFileModsLockBlock(content string, enabled bool) (string, error) {
	content = removeOLSWPanelFileLockBlock(content)
	if !enabled {
		return content, nil
	}
	switch classifyWPFileModsDefinition(content) {
	case wpFileModsConflicting:
		return "", fmt.Errorf("wp-config.php DISALLOW_FILE_MODS must have one literal true definition")
	case wpFileModsLiteralTrue:
		content = fsMethodPattern.ReplaceAllString(content, "")
		block := olsWPanelFileLockBegin + "\n" +
			"define('FS_METHOD', 'direct');\n" +
			olsWPanelFileLockEnd + "\n"
		next := insertBeforeMarker(content, block)
		if next == content {
			return "", fmt.Errorf("wp-config.php marker not found")
		}
		return next, nil
	}
	block := olsWPanelFileLockBegin + "\n" +
		"define('DISALLOW_FILE_MODS', true);\n" +
		"define('FS_METHOD', 'direct');\n" +
		olsWPanelFileLockEnd + "\n"
	next := insertBeforeMarker(content, block)
	if next == content {
		return "", fmt.Errorf("wp-config.php marker not found")
	}
	return next, nil
}

func removeOLSWPanelFileLockBlock(content string) string {
	for {
		start := strings.Index(content, olsWPanelFileLockBegin)
		if start < 0 {
			return content
		}
		end := strings.Index(content[start:], olsWPanelFileLockEnd)
		if end < 0 {
			return content
		}
		end += start + len(olsWPanelFileLockEnd)
		if end < len(content) && content[end] == '\r' {
			end++
		}
		if end < len(content) && content[end] == '\n' {
			end++
		}
		content = content[:start] + content[end:]
	}
}

func init() {
	database.RegisterUpgrade("1.0.4", HardenSiteUnixIsolation)
}

// HardenSiteUnixIsolation migrates existing sites to isolated Unix groups and stricter sensitive-file permissions.
func HardenSiteUnixIsolation() error {
	db := database.GetDB()
	rows, err := db.Query("SELECT domain, web_root, system_user FROM websites")
	if err != nil {
		return fmt.Errorf("查询网站列表失败: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var domain, webRoot, systemUser string
		if err := rows.Scan(&domain, &webRoot, &systemUser); err != nil {
			log.Printf("[权限加固] 读取网站数据失败: %v", err)
			continue
		}
		if err := HardenSiteSensitivePermissions(domain, webRoot, systemUser); err != nil {
			log.Printf("[权限加固] %s: 安全权限设置失败: %v", domain, err)
		}
	}

	return rows.Err()
}

// InstallPluginPermissions sets plugin and key directory permissions without
// changing ownership across the entire site.
func InstallPluginPermissions(domain, systemUser, pluginDir string) error {
	systemUser = strings.TrimSpace(systemUser)
	if systemUser == "" {
		return fmt.Errorf("system user is empty")
	}

	if err := ensureSitePrimaryGroup(systemUser); err != nil {
		return err
	}
	owner := siteOwner(systemUser)

	if pluginDir != "" {
		if _, err := executeCommand("chown", "-R", owner, pluginDir); err != nil {
			return fmt.Errorf("set companion plugin owner: %w", err)
		}
	}

	if domain != "" {
		secretsDir := sitePluginSecretsDir(domain)
		if _, err := os.Stat(secretsDir); err == nil {
			if err := os.Chmod(secretsDir, 0700); err != nil {
				return fmt.Errorf("set companion identity directory permissions: %w", err)
			}
			cfgPath := sitePluginConfigPath(domain)
			if _, err := os.Stat(cfgPath); err == nil {
				if err := os.Chmod(cfgPath, 0600); err != nil {
					return fmt.Errorf("set companion identity permissions: %w", err)
				}
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("inspect companion identity: %w", err)
			}
			if _, err := executeCommand("chown", "-R", owner, secretsDir); err != nil {
				return fmt.Errorf("set companion identity owner: %w", err)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect companion identity directory: %w", err)
		}
	}
	return nil
}
