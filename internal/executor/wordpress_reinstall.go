package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

const (
	wordpressReinstallOperation      = "wordpress_reinstall"
	wordpressReinstallSnapshot       = "before.sql.gz"
	wordpressReinstallSafetyVerified = "reinstall_safety_verified"
	wordpressReinstallSwapIntent     = "reinstall_swap_intent"
	wordpressReinstallClearIntent    = "reinstall_database_clear_intent"
	wordpressReinstallRolledBack     = "reinstall_rolled_back"
	wordpressReinstallCommitted      = "reinstall_committed"
	wordpressReinstallResumingOld    = "reinstall_resuming_original"
	wordpressReinstallResumingNew    = "reinstall_resuming_reset"
)

func ReinstallWordPress(ctx context.Context, webRoot, dbName, dbUser, systemUser string, cfg *config.Config, cleanDefaults, removeThemes bool) error {
	ctx, cancel := withFileBackupCommandTimeout(ctx)
	defer cancel()
	db := database.GetDB()
	if db == nil || cfg == nil {
		return errors.New("面板配置不可用")
	}
	var id int
	var logDir, phpVersion string
	if err := db.QueryRowContext(ctx, `SELECT id,log_dir,COALESCE(NULLIF(php_version,''),'8.3') FROM websites WHERE web_root=? AND system_user=?`, webRoot, systemUser).Scan(&id, &logDir, &phpVersion); err != nil {
		return fmt.Errorf("读取重装网站身份失败: %w", err)
	}
	// The HTTP handler already owns the site operation slot. Backup operations
	// hold the same kernel lock before trying the site slot, which is nonblocking.
	lock, err := AcquireFileBackupOperationLock(ctx)
	if err != nil {
		return fmt.Errorf("获取重装备份锁失败: %w", err)
	}
	defer lock.Close()
	site, err := loadSiteBackupWebsite(ctx, db, id)
	if err != nil {
		return fmt.Errorf("读取旧站数据库配置失败: %w", err)
	}
	if site.WebRoot != webRoot || site.DBName != dbName || site.DBUser != dbUser || site.SystemUser != systemUser || !databaseRestoreNameAllowed(dbName) {
		return errors.New("网站数据库或目录绑定已变化")
	}
	if site.FileLockEnabled {
		return errors.New("该网站已启用文件锁，请先关闭文件锁")
	}
	admissionSite := *site
	if site.Status == models.StatusPaused {
		// A paused root still has to satisfy every backup admission check
		// other than serving traffic. The freeze verifies its disabled vhost.
		admissionSite.Status = models.StatusActive
	}
	if err = validateSiteBackupWebsite(ctx, &admissionSite); err != nil {
		return fmt.Errorf("网站不满足受控停写条件: %w", err)
	}
	if cfg.MariaDB.RootPassword == "" {
		return errors.New("数据库管理凭据不可用")
	}
	password, err := wordPressReinstallPassword(site)
	if err != nil {
		return fmt.Errorf("读取旧站数据库配置失败: %w", err)
	}
	if err = verifyWordPressReinstallDatabaseCredentials(ctx, site, password); err != nil {
		return err
	}
	if _, err = inspectSiteBackupRecoveryRecords(ctx, site, true); err != nil {
		return fmt.Errorf("整理已结束的重装记录失败: %w", err)
	}
	manifest := newSiteBackupManifest(site, wordpressReinstallOperation)
	manifest.ReinstallPaused = site.Status == models.StatusPaused
	dir, err := createSiteBackupDirectory(site, manifest)
	if err != nil {
		return fmt.Errorf("建立重装恢复日志失败: %w", err)
	}
	workspace := wordPressReinstallWorkspace(site, manifest.ID)
	keepRecovery := false
	defer func() {
		if !keepRecovery {
			cleanupWordPressReinstall(site, manifest, dir)
		}
	}()
	if err = os.Mkdir(workspace, 0700); err != nil {
		return fmt.Errorf("创建临时网站目录失败: %w", err)
	}
	if err = verifyFileRestorePrivateDirectory(workspace); err != nil {
		return fmt.Errorf("创建临时网站目录失败: %w", err)
	}
	staged := filepath.Join(workspace, "site")
	if err = os.Mkdir(staged, 0755); err != nil {
		return fmt.Errorf("创建临时网站目录失败: %w", err)
	}
	if err = deployWordPress(ctx, cfg, staged, filepath.Join(workspace, "package")); err != nil {
		return fmt.Errorf("WordPress 部署失败: %w", err)
	}
	if err = installLiteSpeedCachePlugin(ctx, staged, systemUser, phpVersion); err != nil {
		return fmt.Errorf("重装前准备 LiteSpeed Cache 失败: %w", err)
	}
	if err = generateWPConfigWithTablePrefix(staged, site.Domain, dbName, dbUser, password, site.TablePrefix); err != nil {
		return fmt.Errorf("生成 wp-config.php 失败: %w", err)
	}
	if err = ConfigureWPLoginFailureLogging(staged, logDir, systemUser); err != nil {
		return fmt.Errorf("配置 WordPress 登录防爆破审计失败: %w", err)
	}
	if cleanDefaults {
		removeDefaultPlugins(staged)
	}
	if removeThemes {
		removeUnusedThemes(staged)
	}
	stagedSite := *site
	stagedSite.WebRoot = staged
	stagedSite.Domain = ""
	if err = prepareFileRestorePermissions(&stagedSite); err == nil {
		err = verifyFileRestorePermissions(&stagedSite)
	}
	if err == nil {
		err = syncFileRestoreTree(ctx, staged, syncDirectory, func(file *os.File) error { return file.Sync() })
	}
	if err == nil {
		err = syncWordPressReinstallDirectories(site, workspace)
	}
	if err != nil {
		return fmt.Errorf("校验和保存临时网站目录失败: %w", err)
	}
	keepRecovery = true
	f, freezeErr := beginSiteBackupFreeze(ctx, site, manifest, dir, cfg.MariaDB.RootPassword)
	if f == nil {
		// A possibly committed durable transition must keep its owner journal.
		check, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		var status string
		if statusErr := databaseStatusForSite(check, site.ID, &status); statusErr == nil && status != string(models.StatusBackupMaintenance) {
			keepRecovery = false
		}
		return fmt.Errorf("网站停写失败: %w", freezeErr)
	}
	defer f.close()
	if freezeErr == nil {
		freezeErr = runFrozenWordPressReinstall(ctx, f, staged, password)
	}
	if freezeErr != nil {
		recovery, stop := context.WithTimeout(context.Background(), 30*time.Minute)
		defer stop()
		if err = recoverWordPressReinstall(recovery, f); err != nil {
			return fmt.Errorf("重装中断，网站仍处于维护状态，请在备份总览恢复维护: %w", errors.Join(freezeErr, err))
		}
		keepRecovery = false
		return fmt.Errorf("重装失败，已恢复原网站文件和数据库: %w", freezeErr)
	}
	if err = f.thaw(ctx); err != nil {
		return fmt.Errorf("重装已保存，网站仍处于维护状态，请在备份总览恢复维护: %w", err)
	}
	keepRecovery = false
	if err = RemoveWPCodeIntegrityBaseline(site.ID); err != nil {
		log.Printf("WordPress reinstall: remove obsolete code baseline for site %d: %v", site.ID, err)
	}
	return nil
}

func wordPressReinstallPassword(site *models.Website) (string, error) {
	data, err := readWebsiteWPConfig(site)
	if err != nil {
		return "", err
	}
	content := string(data)
	active := siteSecurityPHPWithoutComments(content)
	if err = validateSiteBackupWPLiteralBinding(site, content, active); err != nil {
		return "", err
	}
	literal, ok := siteBackupWPStringConstant(content, active, "DB_PASSWORD")
	if !ok {
		return "", errors.New("无法读取 WordPress 的有效数据库密码")
	}
	password, err := parseWebsiteDBPassword([]byte("define('DB_PASSWORD'," + literal + ");"))
	if err != nil || password == "" || strings.ContainsRune(password, 0) {
		return "", errors.New("无法读取 WordPress 的有效数据库密码")
	}
	return password, nil
}

const wordPressReinstallCredentialQuery = `SELECT CURRENT_USER(), DATABASE();
	SELECT TABLE_SCHEMA, PRIVILEGE_TYPE
	FROM information_schema.SCHEMA_PRIVILEGES
	WHERE GRANTEE=CONCAT(QUOTE(SUBSTRING_INDEX(CURRENT_USER(),'@',1)), '@', QUOTE('localhost'))
	  AND BINARY TABLE_SCHEMA IN (BINARY DATABASE(), BINARY REPLACE(DATABASE(), '_', CONCAT(CHAR(92),'_')));`

func verifyWordPressReinstallDatabaseCredentials(ctx context.Context, site *models.Website, password string) error {
	bounded, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, mariaDBClient(), databaseImportClientArgs(site.DBUser, "--raw", "--skip-column-names", "-D", site.DBName)...)
	cmd.Env = databaseImportEnvironment(password)
	cmd.Stdin = strings.NewReader(wordPressReinstallCredentialQuery)
	cmd.WaitDelay = time.Second
	result := newBoundedCronOutput(8 << 10)
	cmd.Stdout, cmd.Stderr = result, io.Discard
	if err := cmd.Run(); err != nil || result.truncated || !wordPressReinstallGrantResultValid(site, result.String()) {
		return errors.New("WordPress 当前数据库账户或密码无法通过本机连接核验")
	}
	return nil
}

func wordPressReinstallGrantResultValid(site *models.Website, result string) bool {
	session, grants, _ := strings.Cut(strings.TrimSpace(result), "\n")
	if session != site.DBUser+"@localhost\t"+site.DBName {
		return false
	}
	escaped := strings.ReplaceAll(site.DBName, "_", `\_`)
	privileges := make(map[string]map[string]bool, 2)
	for _, row := range strings.Split(grants, "\n") {
		schema, privilege, ok := strings.Cut(row, "\t")
		if !ok || (schema != escaped && schema != site.DBName) || privilege == "" || strings.ContainsRune(privilege, '\t') {
			return false
		}
		if privileges[schema] == nil {
			privileges[schema] = make(map[string]bool)
		}
		privileges[schema][privilege] = true
	}
	// Prefer the literal scope. Never combine privileges granted by separate
	// patterns, and continue to recognize the panel's older unescaped grants.
	own := privileges[escaped]
	if own == nil {
		own = privileges[site.DBName]
	}
	for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "INDEX"} {
		if !own[privilege] {
			return false
		}
	}
	return true
}

func wordPressReinstallWorkspace(site *models.Website, id string) string {
	return filepath.Join(filepath.Dir(site.WebRoot), ".ols-wpanel-reinstall-"+id)
}

func reinstallDatabaseTableCount(ctx context.Context, f *siteBackupFreeze) (string, error) {
	query := fmt.Sprintf("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s'", f.site.DBName)
	return siteBackupSQL(ctx, f.password, query)
}

func checkFrozenWordPressReinstall(ctx context.Context, f *siteBackupFreeze) error {
	if err := f.check(ctx); err != nil {
		return err
	}
	account, err := readSiteBackupDatabaseAccount(ctx, f.site, f.password)
	if err != nil {
		return err
	}
	if !f.manifest.DBAccountLocked || (account != "localhost\ttrue" && account != "localhost\t1") {
		return errors.New("维护期间站点数据库账户的停写状态无法确认")
	}
	return nil
}

func runFrozenWordPressReinstall(ctx context.Context, f *siteBackupFreeze, staged, expectedPassword string) error {
	if err := f.readOnly(ctx); err != nil {
		return err
	}
	if err := checkFrozenWordPressReinstall(ctx, f); err != nil {
		return err
	}
	actualPassword, err := wordPressReinstallPassword(f.site)
	if err != nil || actualPassword != expectedPassword {
		return errors.New("停写核验中发现旧站数据库配置已变化")
	}
	count, err := reinstallDatabaseTableCount(ctx, f)
	if err != nil {
		return err
	}
	if count != "0" {
		f.tables, err = siteBackupLockTables(ctx, f.site, f.password)
		if err != nil {
			return err
		}
	}
	snapshot := filepath.Join(f.dir, wordpressReinstallSnapshot)
	f.manifest.SafetyDatabase = snapshot
	f.manifest.SafetyFiles = staged
	if err = f.save("safety_database_intent"); err != nil {
		return err
	}
	if err = siteBackupDump(ctx, f.site.DBName, f.password, snapshot); err != nil {
		return fmt.Errorf("重装前数据库备份失败: %w", err)
	}
	if err = verifyDatabaseSnapshot(snapshot); err != nil {
		return fmt.Errorf("重装前数据库备份校验失败: %w", err)
	}
	f.manifest.Database, err = hashSiteBackupArtifact(ctx, snapshot, wordpressReinstallSnapshot)
	if err != nil {
		return err
	}
	if err = checkFrozenWordPressReinstall(ctx, f); err != nil {
		return err
	}
	f.manifest.ReinstallOriginalInode, f.manifest.ReinstallStagedInode, err = wordPressReinstallDirectoryIdentity(f.site.WebRoot, staged)
	if err != nil {
		return err
	}
	if err = f.save(wordpressReinstallSafetyVerified); err != nil {
		return err
	}
	if f.tables != nil {
		tables := f.tables
		f.tables = nil
		if err = tables.Close(); err != nil {
			return err
		}
	}
	if err = f.releaseReadOnly(); err != nil {
		return err
	}
	if err = checkFrozenWordPressReinstall(ctx, f); err != nil {
		return err
	}
	if err = f.save(wordpressReinstallSwapIntent); err != nil {
		return err
	}
	if err = siteBackupExchangeFiles(f.site.WebRoot, staged); err != nil {
		return fmt.Errorf("原子替换网站目录失败: %w", err)
	}
	if err = syncWordPressReinstallDirectories(f.site, filepath.Dir(staged)); err != nil {
		return err
	}
	if err = verifyFileRestorePermissions(f.site); err != nil {
		return err
	}
	if err = checkFrozenWordPressReinstall(ctx, f); err != nil {
		return err
	}
	if err = f.save(wordpressReinstallClearIntent); err != nil {
		return err
	}
	if err = clearSiteBackupDatabase(ctx, f.site, f.password); err != nil {
		return fmt.Errorf("重装清理旧数据库失败: %w", err)
	}
	if count, err = reinstallDatabaseTableCount(ctx, f); err != nil || count != "0" {
		return errors.New("重装后网站数据库未通过空库校验")
	}
	if err = checkFrozenWordPressReinstall(ctx, f); err != nil {
		return err
	}
	return f.save(wordpressReinstallCommitted)
}

func syncWordPressReinstallDirectories(site *models.Website, workspace string) error {
	return errors.Join(siteBackupSyncDir(workspace), siteBackupSyncDir(filepath.Dir(site.WebRoot)))
}

func wordPressReinstallFilesSwapped(f *siteBackupFreeze, staged string) (bool, error) {
	if config.AppConfig == nil {
		return false, errors.New("面板配置不可用")
	}
	if _, err := validateFileRestoreRoot(config.AppConfig.Paths.WWWRoot, f.site.WebRoot); err != nil {
		return false, err
	}
	if err := verifyFileRestorePrivateDirectory(filepath.Dir(staged)); err != nil {
		return false, err
	}
	old, new := f.manifest.ReinstallOriginalInode, f.manifest.ReinstallStagedInode
	live, private, err := wordPressReinstallDirectoryIdentity(f.site.WebRoot, staged)
	if err != nil {
		return false, err
	}
	switch {
	case old > 0 && new > 0 && live == old && private == new:
		return false, nil
	case old > 0 && new > 0 && live == new && private == old:
		return true, nil
	default:
		return false, errors.New("无法核对两个网站目录的恢复身份")
	}
}

func recoverWordPressReinstall(ctx context.Context, f *siteBackupFreeze) (err error) {
	// Persist the known phase on failure. A retry repeats only idempotent work.
	defer func() {
		if err != nil {
			f.manifest.RequiresAttention = true
			f.manifest.Message = safeSiteBackupMessage(err)
			_ = f.save(f.manifest.Phase)
		}
	}()
	workspace := wordPressReinstallWorkspace(f.site, f.manifest.ID)
	staged := filepath.Join(workspace, "site")
	phase := f.manifest.Phase
	if phase == wordpressReinstallSwapIntent || phase == wordpressReinstallClearIntent {
		if err = checkFrozenWordPressReinstall(ctx, f); err != nil {
			return err
		}
		swapped, err := wordPressReinstallFilesSwapped(f, staged)
		if err != nil {
			return err
		}
		// A previous phase write can reach the filesystem before its parent
		// sync fails. Publish a rollback-safe intent again before changing
		// either component so a second interruption can always recover.
		if err = f.save(phase); err != nil {
			return err
		}
		if phase == wordpressReinstallClearIntent {
			if err = validSiteBackupArtifact(f.dir, f.manifest.Database, wordpressReinstallSnapshot, true); err != nil {
				return fmt.Errorf("重装前数据库备份校验失败: %w", err)
			}
			if err = drainSiteBackupDatabase(ctx, f.site, f.password); err != nil {
				return err
			}
			if err = clearSiteBackupDatabase(ctx, f.site, f.password); err != nil {
				return err
			}
			if imported := siteBackupImport(filepath.Join(f.dir, wordpressReinstallSnapshot), f.site.DBName, f.password); !imported.Success {
				return errors.New("重装前的数据库备份恢复失败")
			}
		}
		if swapped {
			if err = siteBackupExchangeFiles(f.site.WebRoot, staged); err != nil {
				return err
			}
		}
		if err = syncWordPressReinstallDirectories(f.site, workspace); err != nil {
			return err
		}
		if swapped, err = wordPressReinstallFilesSwapped(f, staged); err != nil || swapped {
			return errors.Join(errors.New("原网站目录尚未通过恢复核验"), err)
		}
		if err = f.save(wordpressReinstallRolledBack); err != nil {
			return err
		}
	} else if !safeSiteBackupRecoveryPhase(f.manifest.Operation, phase) {
		return errors.New("无法核验重装恢复阶段，网站继续维护")
	}
	if err = f.thaw(ctx); err != nil {
		return err
	}
	if phase == wordpressReinstallCommitted || phase == wordpressReinstallResumingNew {
		_ = RemoveWPCodeIntegrityBaseline(f.site.ID)
	}
	return nil
}

func removeWordPressReinstallArtifacts(site *models.Website, manifest *models.SiteBackupManifest, dir string) error {
	if config.AppConfig == nil || !validSiteBackupID(manifest.ID) || filepath.Base(dir) != manifest.ID {
		return errors.New("重装恢复目录无效")
	}
	if _, err := validateFileRestoreRoot(config.AppConfig.Paths.WWWRoot, site.WebRoot); err != nil {
		return err
	}
	root, err := siteBackupRoot(site)
	if err != nil {
		return err
	}
	if dir != filepath.Join(filepath.Dir(root), "site-operations", manifest.ID) {
		return errors.New("重装日志不属于此网站的操作目录")
	}
	if err = verifySiteBackupParentDirectories(dir); err != nil {
		return err
	}
	cleanupUnusedSiteBackupMaintenancePage(site, manifest)
	workspace := wordPressReinstallWorkspace(site, manifest.ID)
	// The workspace has no site-writable ancestors and was allocated as root.
	// Its retained old or staged tree is never removed before resolving maintenance.
	if _, err = os.Lstat(workspace); err == nil {
		if err = verifyFileRestorePrivateDirectory(workspace); err != nil {
			return err
		}
		if err = os.RemoveAll(workspace); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.RemoveAll(dir)
}

func cleanupWordPressReinstall(site *models.Website, manifest *models.SiteBackupManifest, dir string) {
	if err := removeWordPressReinstallArtifacts(site, manifest, dir); err != nil {
		log.Printf("WordPress reinstall: retained recovery artifacts for site %d: %v", site.ID, err)
	}
}
