package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/collector"
	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/executor"
	"github.com/zangwp/OLS-WPanel/internal/handlers"
	"github.com/zangwp/OLS-WPanel/internal/middleware"
	"github.com/zangwp/OLS-WPanel/internal/router"
	"github.com/zangwp/OLS-WPanel/web"

	"golang.org/x/crypto/bcrypt"
)

// Release builds set Version and BuildTime through linker flags.
var (
	Version   = "dev"
	BuildTime = "unknown"
)

const (
	wpCoreUpdateWorkerShutdownTimeout = 30 * time.Second
	panelHTTPShutdownTimeout          = 30 * time.Second
	panelReadHeaderTimeout            = 10 * time.Second
	panelIdleTimeout                  = 2 * time.Minute
	panelMaxHeaderBytes               = 1 << 20
)

type wpCoreUpdateWorkerLifecycle interface {
	Start() error
	Stop(context.Context) error
}

type wpCoreUpdateWorkerFactory func(*config.Config) (wpCoreUpdateWorkerLifecycle, error)

func main() {
	configPath := flag.String("config", "/www/ols-wpanel/config.json", "配置文件路径")
	resetAdmin := flag.Bool("reset-admin", false, "一键重置管理员账号密码")
	refreshWhitelist := flag.Bool("refresh-whitelist", false, "手动触发白名单刷新")
	unbanAll := flag.Bool("unban-all", false, "一键清空所有IP封禁记录")
	recordFail2banIP := flag.String("record-fail2ban", "", "记录 Fail2ban 封禁 IP")
	banJail := flag.String("ban-jail", "", "Fail2ban jail 名称")
	banTime := flag.Int("ban-bantime", 0, "Fail2ban 本次封禁秒数")
	banCount := flag.Int("ban-count", 0, "Fail2ban 累计封禁次数")
	banRestored := flag.Bool("ban-restored", false, "Fail2ban 重启恢复事件")
	unbanFail2banIP := flag.String("unban-fail2ban", "", "记录 Fail2ban 解封 IP")
	fileBackup := flag.String("file-backup", "", "执行文件备份: siteID:mode")
	runScheduledCron := flag.Int("run-scheduled-cron", 0, "内部使用：执行 "+config.ProductName+" 受管计划任务")
	runAutoBackup := flag.Bool("run-auto-backup", false, "手动触发自动备份（测试用）")
	vpsTool := flag.String("vps-tool", "", "VPS operation")
	vpsValue := flag.String("vps-value", "", "VPS operation option")
	showInfo := flag.Bool("info", false, "查看面板信息")
	repairConfigCheck := flag.Bool("repair-config-check", false, "内部使用：只读校验 repair 配置")
	updateWatchdog := flag.String("update-watchdog", "", "内部使用：面板更新健康检查守护")
	panelDBRestorePlan := flag.String("panel-db-restore-plan", "", "内部使用：执行面板数据库恢复计划")
	systemPackageUpdatePlan := flag.String("system-package-update-plan", "", "内部使用：执行系统软件包更新计划")
	flag.Parse()

	if *repairConfigCheck {
		result, err := config.CheckRepairConfig(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			fmt.Fprintln(os.Stderr, "repair_config_output_failed")
			os.Exit(1)
		}
		return
	}

	if *showInfo {
		cfg, err := config.LoadConfig(*configPath)
		if err != nil {
			log.Fatalf("加载配置失败: %v", err)
		}
		fmt.Printf("%s 面板信息\n", config.ProductName)
		fmt.Println("管理 VPS 与 WordPress 网站：网站、数据库、缓存、备份和服务器维护。")
		fmt.Println("─────────────────")
		if BuildTime != "" && BuildTime != "unknown" {
			displayTime := BuildTime
			if bt, err := time.Parse(time.RFC3339, BuildTime); err == nil {
				tz := getSysTimezone()
				if loc, err := time.LoadLocation(tz); err == nil {
					displayTime = bt.In(loc).Format("2006-01-02 15:04:05")
				} else {
					displayTime = bt.Local().Format("2006-01-02 15:04:05")
				}
			}
			fmt.Printf("版本: %s (构建: %s)\n", Version, displayTime)
		} else {
			fmt.Printf("版本: %s\n", Version)
		}
		fmt.Printf("HTTPS 端口: %d\n", cfg.Panel.TLSPort)
		fmt.Printf("安全入口: /%s\n", cfg.Panel.RandomSuffix)
		fmt.Printf("数据目录: %s\n", cfg.Panel.DataDir)
		fmt.Printf("配置文件: %s\n", *configPath)
		return
	}

	// Every state-changing daemon/CLI mode must prove both the config identity
	// and the identities of the running executable and managed cron file first.
	// The signed installer candidate's --info and --repair-config-check paths
	// above are intentionally read-only exemptions. The update watchdog is the
	// only non-canonical executable: it is anchored to the protected rollback
	// plan and old-binary inode before the database or system is touched.
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	if *updateWatchdog != "" {
		if flag.NFlag() != 2 || flag.NArg() != 0 {
			log.Fatal("更新守护模式只允许 --update-watchdog 与 --config")
		}
		if err := executor.ValidateUpdateWatchdogDistributionIdentity(cfg, *configPath, *updateWatchdog); err != nil {
			log.Fatalf("OLS WPanel更新守护身份校验失败: %v", err)
		}
		if err := database.Open(cfg.SQLite.Path); err != nil {
			log.Printf("更新守护无法打开数据库，仍将尝试恢复: %v", err)
		}
		defer database.Close()
		if err := executor.SignalUpdateWatchdogReady(cfg, *configPath, *updateWatchdog); err != nil {
			_ = database.Close()
			log.Fatalf("更新守护就绪握手失败: %v", err)
		}
		if err := executor.RunUpdateWatchdog(cfg, *configPath, *updateWatchdog); err != nil {
			_ = database.Close()
			log.Fatalf("更新守护未能完成: %v", err)
		}
		return
	}
	if err := executor.ValidateRuntimeDistributionIdentity(cfg.Systemd.BinaryPath, cfg.Paths.CronFile); err != nil {
		log.Fatalf("OLS WPanel运行身份校验失败: %v", err)
	}

	if *systemPackageUpdatePlan != "" {
		if err := executor.RunSystemPackageUpdatePlan(*systemPackageUpdatePlan); err != nil {
			log.Printf("系统软件包更新失败: %v", err)
			os.Exit(1)
		}
		return
	}
	if *panelDBRestorePlan != "" {
		if err := executor.RunPanelDBRestorePlan(cfg, *panelDBRestorePlan); err != nil {
			log.Printf("面板数据库恢复失败: %v", err)
			os.Exit(1)
		}
		return
	}
	shortLivedDBUser := *vpsTool != "" || *recordFail2banIP != "" || *unbanFail2banIP != "" || *runScheduledCron > 0 ||
		*resetAdmin || *refreshWhitelist || *unbanAll || *fileBackup != "" || *runAutoBackup
	pendingMaintenancePlan := ""
	restorePlan := ""
	if shortLivedDBUser {
		releaseDB, err := executor.AcquirePanelDBWriter(cfg)
		if err != nil {
			log.Fatalf("面板数据库操作无法开始: %v", err)
		}
		defer releaseDB()
	} else {
		pendingMaintenancePlan = executor.PendingPanelInstallRepairPath(cfg)
		if pendingMaintenancePlan == "" {
			pendingMaintenancePlan = executor.ResumePendingPanelUpdate(cfg, *configPath, Version)
		}
		if pendingMaintenancePlan == "" {
			restorePlan = executor.PendingPanelDBRestorePath(cfg)
			pendingMaintenancePlan = restorePlan
		}
	}
	if *vpsTool != "" {
		if err := runVPSCLI(cfg, *vpsTool, *vpsValue); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *recordFail2banIP != "" || *unbanFail2banIP != "" {
		handleFail2banCLI(cfg, *recordFail2banIP, *unbanFail2banIP, *banJail, *banTime, *banCount, *banRestored)
		return
	}

	failStartup := func(err error) {
		if restorePlan == "" {
			log.Fatal(err)
		}
		stopUnacceptedPanel(err)
	}
	if restorePlan != "" {
		if _, err := executor.PanelDBRestoreDecision(cfg, restorePlan, false); err != nil {
			failStartup(err)
			return
		}
	}
	if pendingMaintenancePlan != "" {
		err = database.OpenVerificationDatabase(cfg.SQLite.Path)
	} else {
		err = database.Open(cfg.SQLite.Path)
	}
	if err != nil {
		failStartup(fmt.Errorf("打开数据库失败: %w", err))
		return
	}
	defer database.Close()

	// Managed cron runs frequently and must use the stable schema.
	// Do not depend on startup migrations or start migrations, plugin deployment, or schedulers.
	if *runScheduledCron > 0 {
		result := executor.RunScheduledCron(*runScheduledCron)
		if !result.Success {
			log.Print(result.Message)
			os.Exit(1)
		}
		return
	}

	if *resetAdmin {
		resetAllAdmin(cfg, *configPath)
		return
	}

	if *refreshWhitelist {
		result := executor.RunWhitelistRefresh()
		if exitCode := writeWhitelistRefreshCLIResult(os.Stderr, result.Success, result.Message); exitCode != 0 {
			os.Exit(exitCode)
		}
		return
	}

	if *unbanAll {
		fmt.Println(executor.UnbanAllIPs())
		return
	}

	if *fileBackup != "" {
		parts := strings.SplitN(*fileBackup, ":", 3)
		if len(parts) >= 2 {
			siteID, _ := strconv.Atoi(parts[0])
			keepCount := 3
			if len(parts) >= 3 {
				keepCount, _ = strconv.Atoi(parts[2])
			}
			if keepCount <= 0 {
				keepCount = 3
			}
			msg, err := executor.ExecuteFileBackup(siteID, parts[1], keepCount)
			if err != nil {
				log.Printf("文件备份失败: %v", err)
				os.Exit(1)
			}
			log.Println(msg)
		}
		return
	}

	if *runAutoBackup {
		executor.RunAutoBackup()
		return
	}

	if err := database.RunMigrations(); err != nil {
		failStartup(fmt.Errorf("数据库迁移失败: %w", err))
		return
	}
	completeUpgrades := func() error {
		executor.EnsureCacheHelperPlugin(web.PluginFS)
		return database.RunUpgrades()
	}
	if pendingMaintenancePlan == "" {
		if err := completeUpgrades(); err != nil {
			log.Fatalf("数据库升级失败: %v", err)
		}
	} else if err := database.PrepareUpgrades(); err != nil {
		failStartup(fmt.Errorf("维护期间数据库升级失败: %w", err))
		return
	}
	ready := make(chan struct{})
	initialized := make(chan struct{})
	r, closeAccountSecurity := router.SetupRouterForStartup(cfg, web.TemplatesFS, web.StaticFS, Version, *configPath, ready)
	defer closeAccountSecurity()
	port, useTLS := executor.PanelListenEndpoint(cfg)
	if port == 0 {
		failStartup(errors.New("面板监听端口配置无效"))
		return
	}
	server := newPanelHTTPServer(fmt.Sprintf(":%d", port), gatePanelStartupHTTP(ready, initialized, pendingMaintenancePlan != "", r))
	if useTLS {
		if err := executor.InitializePanelCertificate(cfg.Panel.TLSCertPath, cfg.Panel.TLSKeyPath); err != nil {
			failStartup(fmt.Errorf("载入面板 TLS 证书失败: %w", err))
			return
		}
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: executor.GetPanelCertificate}
	}
	serverErr := make(chan error, 1)
	go func() {
		if useTLS {
			log.Printf("%s 启动于端口 %d (HTTPS)", config.ProductName, port)
			serverErr <- server.ListenAndServeTLS("", "")
			return
		}
		log.Printf("%s 启动于端口 %d（HTTP，未配置TLS）", config.ProductName, port)
		serverErr <- server.ListenAndServe()
	}()

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	defer server.Close()

	waitRestore := func(final bool) error {
		return waitForPanelDecision(ctx, func() (bool, error) {
			return executor.PanelDBRestoreDecision(cfg, restorePlan, final)
		}, serverErr, time.Second)
	}
	if pendingMaintenancePlan != "" {
		if restorePlan != "" {
			err = waitRestore(false)
		} else {
			err = waitForPanelAcceptance(ctx, pendingMaintenancePlan, serverErr, time.Second)
		}
		if err == nil {
			err = completeUpgrades()
		}
		if err != nil {
			_ = server.Close()
			if !errors.Is(err, context.Canceled) {
				failStartup(fmt.Errorf("面板启动验收失败: %w", err))
			}
			return
		}
	}
	if err := seedAdminUser(cfg); err != nil {
		if restorePlan != "" {
			_ = server.Close()
			failStartup(err)
			return
		}
		log.Print(err)
	}
	close(initialized)
	if restorePlan != "" {
		if err := waitRestore(true); err != nil {
			_ = server.Close()
			if !errors.Is(err, context.Canceled) {
				failStartup(fmt.Errorf("数据库恢复启动验收失败: %w", err))
			}
			return
		}
	}
	maintenanceCtx, stopMaintenance := context.WithCancel(context.Background())
	defer stopMaintenance()
	// Start restores locks synchronously before site writes and workers begin.
	if err := executor.DefaultMaintenanceManager().Start(maintenanceCtx); err != nil {
		log.Printf("维护窗口启动恢复未完成（相关网站将保持写操作门禁并自动重试）: %v", err)
	}
	// Optimizer is retired; existing installations are migrated explicitly from Website Details.
	// Restore maintenance windows before starting asynchronous plugin installation.
	executor.GoSafe(executor.EnsurePHPExifExtension)
	executor.GoSafe(executor.EnsureImageBatchBinaries)
	aiDevelopmentService := executor.NewAIDevelopmentAccessService(database.GetDB())
	if err := aiDevelopmentService.ReconcilePending(context.Background()); err != nil {
		log.Printf("AI 开发授权中间状态恢复失败（相关网站将继续保持操作门禁）: %v", err)
	}
	executor.ResetStuckImageOptimizationJobs()
	executor.SetAIDevelopmentPanelVersion(Version)
	if err := aiDevelopmentService.RefreshEnabledHandoffs(context.Background()); err != nil {
		log.Printf("AI 开发服务器交接文档刷新失败: %v", err)
	}

	log.Println("数据库初始化完成")
	if reconciled, err := executor.ReconcileInterruptedManualCronJobs(database.GetDB()); err != nil {
		log.Printf("手动计划任务中断状态收敛失败: %v", err)
	} else if reconciled > 0 {
		log.Printf("已收敛 %d 个因面板重启中断的手动计划任务", reconciled)
	}
	if reconciled, err := executor.ReconcileInterruptedLogAnalysisJobs(database.GetDB()); err != nil {
		log.Printf("日志分析中断状态收敛失败: %v", err)
	} else if reconciled > 0 {
		log.Printf("已收敛 %d 个因面板重启中断的日志分析任务", reconciled)
	}
	if reconciled, err := executor.ReconcileMigratedWebsiteStatuses(context.Background(), database.GetDB(), cfg); err != nil {
		log.Printf("已搬家源站状态收敛跳过: %v", err)
	} else if reconciled > 0 {
		log.Printf("已收敛 %d 个历史搬家源站状态", reconciled)
	}

	executor.InitQueue(cfg)
	log.Println("任务队列初始化完成")
	var inventoryWorker *executor.WPInventoryWorker
	var inventoryScheduler *executor.WPInventoryScheduler
	var coreUpdateWorker wpCoreUpdateWorkerLifecycle
	if candidate, err := executor.NewWPInventoryWorker(cfg); err != nil {
		log.Println("WordPress 库存后台任务未启动")
	} else if err := candidate.Start(); err != nil {
		log.Println("WordPress 库存后台任务未启动")
	} else {
		inventoryWorker = candidate
		log.Println("WordPress 库存后台任务已启动")
		if scheduler, err := executor.NewWPInventoryScheduler(); err != nil {
			log.Println("WordPress 库存自动刷新未启动")
		} else if err := scheduler.Start(); err != nil {
			log.Println("WordPress 库存自动刷新未启动")
		} else {
			inventoryScheduler = scheduler
			log.Println("WordPress 库存自动刷新已启动")
		}
	}
	if candidate, err := startWPCoreUpdateWorker(cfg, func(cfg *config.Config) (wpCoreUpdateWorkerLifecycle, error) {
		return executor.NewWPCoreUpdateWorker(cfg)
	}); err != nil {
		log.Println("WordPress 更新后台任务未启动")
	} else {
		coreUpdateWorker = candidate
		log.Println("WordPress 更新后台任务已启动")
	}
	// The OLS release line intentionally does not start the legacy site-migration worker.
	// A future OLS-native migration protocol must be audited and tested
	// before this feature is exposed again.
	log.Println("网站搬家功能在当前 OpenLiteSpeed 版本中未启用")

	collector.Start()

	if err := executor.ApplyFail2banSettings(); err != nil {
		log.Printf("Fail2ban 配置应用失败: %v", err)
	}
	if err := executor.EnsureOLSWebAdminConfigReadAccess(); err != nil {
		log.Printf("OpenLiteSpeed WebAdmin configuration read access: %v", err)
	}
	if installed, err := executor.EnsureOLSUploadCleanupProtection(cfg.Paths.OLSMainConfig, cfg.Paths.OLSManagedConfig); err != nil {
		log.Printf("OpenLiteSpeed 上传缓冲目录清理例外配置失败: %v", err)
	} else if installed {
		log.Println("已配置 OpenLiteSpeed 上传缓冲目录清理例外")
	}
	executor.EnsureOperationLogRetention()
	executor.EnsureAllSiteLogrotateConfigs()
	// WordPress safety baseline (idempotent, only writes if not present)
	if err := executor.EnsureOpenLiteSpeedServiceRegistration(); err != nil {
		log.Printf("OpenLiteSpeed service registration recovery failed: %v", err)
	}
	if err := executor.EnsurePanelACMEContext(); err != nil {
		log.Printf("Panel ACME routing migration failed: %v", err)
	}
	executor.EnsureWordPressBaseline()
	// Rebuild all virtual hosts so upgraded templates and LSPHP settings take effect.
	executor.GoSafe(func() {
		if err := executor.RegenerateAllSitesOLSConfigs(); err != nil {
			log.Printf("OpenLiteSpeed 虚拟主机批量重建部分失败: %v", err)
		}
		if err := executor.EnqueueInitialCloudflareRefresh(); err != nil {
			log.Printf("Cloudflare initial refresh not queued: %v", err)
		}
	})
	log.Println("OpenLiteSpeed + LSPHP + LiteSpeed Cache 运行环境已就绪")
	log.Println("Fail2ban 配置初始化完成")
	executor.EnsurePanelCommands()
	// Password-based remote backups require sshpass; startup only reports missing software.
	if _, err := exec.LookPath("sshpass"); err != nil {
		log.Println("sshpass 未安装，远程备份密码认证功能不可用；请通过安装脚本或包管理器手动安装")
	}
	executor.StartProcessGuard()
	executor.StartFirewallPortRuleManager()
	executor.StartAlertMonitor(Version)
	executor.DefaultWPAnomalyMonitor(cfg)
	executor.StartOOMMonitor()
	executor.StartTelemetry(Version)
	executor.StartPanelAutoUpdateScheduler(Version, *configPath, cfg)
	executor.StartWPPackageAutoUpdateScheduler(cfg)
	log.Println("WordPress config baseline ensured")
	log.Println("进程守护已启动")
	log.Println("告警监控已启动")
	log.Println("OOM 事故监控已启动")
	executor.StartAutoBackupScheduler()
	log.Println("自动备份调度器已启动")
	executor.StartRemoteBackupMaintenanceScheduler()
	log.Println("远程备份自动维护调度器已启动")
	executor.StartDBBackupScheduler()
	log.Println("面板数据库备份调度器已启动")
	executor.StartSSLRenewalScheduler()
	log.Println("SSL 自动续期调度器已启动")
	executor.StartWPSecurityEventIngestor()
	log.Println("WordPress 安全探测事件持久化调度器已启动")
	executor.StartFail2banSyncScheduler()
	log.Println("Fail2ban 封禁状态同步调度器已启动")
	go func() {
		for {
			time.Sleep(30 * time.Minute)
			middleware.GlobalSessionStore.CleanExpired()
		}
	}()

	wpAccessContext, stopWPAccessBroker := context.WithCancel(context.Background())
	defer stopWPAccessBroker()
	wpAccessBroker, wpAccessErr := handlers.StartWPPanelAccessBroker(wpAccessContext)
	if wpAccessErr != nil {
		log.Printf("WordPress 授权登录不可用，普通登录仍可使用: %v", wpAccessErr)
	} else {
		defer wpAccessBroker.Close()
	}
	if useTLS {
		executor.StartPanelCertificateRenewal(cfg)
	}
	close(ready)
	var serveErr error
	select {
	case <-ctx.Done():
		log.Println("正在关闭面板...")
		executor.ClosePanelOperationAdmission()
		executor.StopAlertMonitor()
		ctx, cancel := context.WithTimeout(context.Background(), panelHTTPShutdownTimeout)
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("HTTP 服务优雅关闭超时: %v", err)
			_ = server.Close()
		}
		cancel()
	case serveErr = <-serverErr:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		} else {
			log.Printf("面板 HTTP 服务异常退出: %v", serveErr)
		}
	}
	executor.ClosePanelOperationAdmission()
	executor.StopAlertMonitor()
	queueCtx, queueCancel := context.WithTimeout(context.Background(), panelHTTPShutdownTimeout)
	if err := executor.GlobalQueue.Shutdown(queueCtx); err != nil {
		log.Printf("运行中的任务未在关闭等待期内结束；外部强制终止仍可能中断恢复，请核对安全快照/操作日志: %v", err)
	}
	queueCancel()
	executor.GlobalAdminer.DisableAll()
	executor.StopAllImageOptimizationJobsForShutdown(wpCoreUpdateWorkerShutdownTimeout)
	if coreUpdateWorker != nil {
		if err := stopWPCoreUpdateWorker(coreUpdateWorker, wpCoreUpdateWorkerShutdownTimeout); err != nil {
			log.Println("WordPress 核心更新后台任务关闭超时")
		}
	}
	if inventoryScheduler != nil {
		if err := inventoryScheduler.Stop(context.Background()); err != nil {
			log.Println("WordPress 库存自动刷新关闭失败")
		}
	}
	if inventoryWorker != nil {
		if err := inventoryWorker.Stop(context.Background()); err != nil {
			log.Println("WordPress 库存后台任务关闭失败")
		}
	}
	executor.StopWPSecurityEventIngestor()
	// Fatal exits skip deferred cleanup, so close the local authorization broker
	// before checking serveErr as well as on normal function return.
	stopWPAccessBroker()
	if wpAccessBroker != nil {
		_ = wpAccessBroker.Close()
	}
	if serveErr != nil {
		log.Fatalf("面板服务启动失败: %v", serveErr)
	}
}

func newPanelHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: panelReadHeaderTimeout,
		IdleTimeout:       panelIdleTimeout,
		MaxHeaderBytes:    panelMaxHeaderBytes,
	}
}

func startWPCoreUpdateWorker(cfg *config.Config, factory wpCoreUpdateWorkerFactory) (wpCoreUpdateWorkerLifecycle, error) {
	if cfg == nil || factory == nil {
		return nil, fmt.Errorf("invalid core update worker startup")
	}
	worker, err := factory(cfg)
	if err != nil {
		return nil, err
	}
	if worker == nil {
		return nil, fmt.Errorf("core update worker unavailable")
	}
	if err := worker.Start(); err != nil {
		return nil, err
	}
	return worker, nil
}

func stopWPCoreUpdateWorker(worker wpCoreUpdateWorkerLifecycle, timeout time.Duration) error {
	if worker == nil || timeout <= 0 {
		return fmt.Errorf("invalid core update worker shutdown")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return worker.Stop(ctx)
}

func handleFail2banCLI(cfg *config.Config, recordIP, unbanRecordIP, jail string, banTime, banCount int, restored bool) {
	if err := database.Open(cfg.SQLite.Path); err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	defer database.Close()
	if recordIP != "" {
		if err := executor.RecordFail2banBan(recordIP, jail, banTime, banCount, restored); err != nil {
			log.Fatalf("Fail2ban 封禁记录失败: %v", err)
		}
	}
	if unbanRecordIP != "" {
		if err := executor.RecordFail2banUnban(unbanRecordIP, jail); err != nil {
			log.Fatalf("Fail2ban 解封记录失败: %v", err)
		}
	}
}

// A normal exit is restarted by existing Restart=always units. Ask systemd
// to stop this service so that an interrupted restore stays offline.
func stopUnacceptedPanel(cause error) {
	log.Printf("数据库恢复验收终止，保留恢复计划和备份: %v", cause)
	if os.Getenv("INVOCATION_ID") == "" {
		return
	}
	stopped, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := exec.CommandContext(ctx, "systemctl", "--no-block", "stop", "ols-wpanel.service").Run()
	cancel()
	if err != nil {
		log.Printf("请求停服失败，等待管理员停止进程: %v", err)
		_ = database.Close()
		<-stopped.Done()
	}
}

func seedAdminUser(cfg *config.Config) error {
	db := database.GetDB()

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM admin_users").Scan(&count); err != nil {
		return fmt.Errorf("读取管理员账户失败: %w", err)
	}
	if count > 0 {
		return nil
	}

	_, err := db.Exec(
		"INSERT INTO admin_users (username, password_hash) VALUES (?, ?)",
		cfg.Admin.Username, cfg.Admin.PasswordHash,
	)
	if err != nil {
		return fmt.Errorf("创建管理员用户失败: %w", err)
	}
	log.Println("管理员用户已从 config.json 初始化")
	return nil
}

func resetAllAdmin(cfg *config.Config, configPath string) {
	username := "wpadmin"
	webPass := randomString(16)
	basicPass := randomString(16)

	webHash, err := bcrypt.GenerateFromPassword([]byte(webPass), 12)
	if err != nil {
		fmt.Printf("错误: 密码加密失败: %v\n", err)
		os.Exit(1)
	}
	basicHash, err := bcrypt.GenerateFromPassword([]byte(basicPass), 12)
	if err != nil {
		fmt.Printf("错误: 密码加密失败: %v\n", err)
		os.Exit(1)
	}

	// Update SQLite (Web login)
	db := database.GetDB()
	var count int
	db.QueryRow("SELECT COUNT(*) FROM admin_users").Scan(&count)
	if count == 0 {
		_, err = db.Exec("INSERT INTO admin_users (username, password_hash) VALUES (?, ?)", username, string(webHash))
	} else {
		_, err = db.Exec("UPDATE admin_users SET username = ?, password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1",
			username, string(webHash))
	}
	if err != nil {
		fmt.Printf("错误: 更新数据库失败: %v\n", err)
		os.Exit(1)
	}

	// Update config.json (BasicAuth)
	data, err := os.ReadFile(configPath)
	if err == nil {
		var cfgMap map[string]map[string]interface{}
		if json.Unmarshal(data, &cfgMap) == nil {
			if ba, ok := cfgMap["basic_auth"]; ok {
				ba["username"] = username
				ba["password_hash"] = string(basicHash)
			}
			if admin, ok := cfgMap["admin"]; ok {
				admin["username"] = username
				admin["password_hash"] = string(webHash)
			}
			if newData, err := json.MarshalIndent(cfgMap, "", "  "); err == nil {
				if err := os.WriteFile(configPath, newData, 0600); err != nil {
					fmt.Printf("错误: 写入配置文件失败: %v\n", err)
					fmt.Println("BasicAuth 密码未更新，请检查配置文件权限")
					os.Exit(1)
				}
			}
		}
	}

	fmt.Println("")
	fmt.Println("═══ 管理员账号已重置 ═══")
	fmt.Println("")
	fmt.Println("已将 BasicAuth 和面板 Web 登录的用户名统一修改为 wpadmin")
	fmt.Println("")
	fmt.Println("BasicAuth 认证（浏览器弹窗，随机入口第一层）：")
	fmt.Printf("  密码: %s\n", basicPass)
	fmt.Println("")
	fmt.Println("面板 Web 登录（页面表单，BasicAuth 通过后）：")
	fmt.Printf("  密码: %s\n", webPass)
	fmt.Println("")
	fmt.Println("⚠  登录后请在「面板设置」中修改密码")
	fmt.Println("═══ ═══════════════════ ═══")
	fmt.Println("")
	fmt.Println("正在重启面板...")
	exec.Command("systemctl", "restart", "ols-wpanel").Run()
}

func randomString(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, n)
	for i := range result {
		idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		result[i] = chars[idx.Int64()]
	}
	return string(result)
}

func getSysTimezone() string {
	out, _ := exec.Command("bash", "-c", "timedatectl show --property=Timezone --value 2>/dev/null").CombinedOutput()
	tz := strings.TrimSpace(string(out))
	if tz == "" {
		if data, err := os.ReadFile("/etc/timezone"); err == nil {
			tz = strings.TrimSpace(string(data))
		}
	}
	if tz == "" {
		return "UTC"
	}
	return tz
}
