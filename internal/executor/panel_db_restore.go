package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
)

const (
	panelDBRestoreStatusFile   = "panel-db-restore-status.json"
	panelDBRestoreHandoffGrace = 30 * time.Second
)

type PanelDBRestoreStatus struct {
	ID                string `json:"id"`
	RequestID         string `json:"request_id,omitempty"`
	Status            string `json:"status"`
	Message           string `json:"message"`
	SafeBackupName    string `json:"safe_backup_name,omitempty"`
	UpdatedAt         string `json:"updated_at"`
	DatabaseUntouched bool   `json:"database_untouched,omitempty"`
	RequiresRecovery  bool   `json:"requires_recovery,omitempty"`
}

type panelDBRestorePlan struct {
	ID                string `json:"id"`
	RequestID         string `json:"request_id,omitempty"`
	DBPath            string `json:"db_path"`
	BackupPath        string `json:"backup_path"`
	SafeBackup        string `json:"safe_backup"`
	StatusPath        string `json:"status_path"`
	PlanPath          string `json:"plan_path"`
	HealthURL         string `json:"health_url"`
	InputDir          string `json:"input_dir,omitempty"`
	VerifyStartup     bool   `json:"verify_startup,omitempty"`
	StartupAuthorized bool   `json:"startup_authorized,omitempty"`
}

var (
	ErrInvalidPanelDBRestoreBackup  = errors.New("无法安全恢复此备份")
	ErrPanelDBRestoreHandoffUnknown = errors.New("无法确认独立恢复任务是否启动，已保留恢复文件")
	panelDBRestorePreparing         atomic.Bool
	panelLifecycleMu                sync.Mutex
	panelDBRestoreCommand           = func(name string, args ...string) error {
		timeout := 95 * time.Second
		if name == "systemd-run" {
			timeout = 10 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	panelDBRestoreHealthCheck  = healthCheck
	panelDBRestoreWaitHealth   = waitPanelDBRestoreHealth
	panelDBRestoreUnitInactive = systemdUnitConfirmedInactive
	panelDBRestoreStopAndWait  = stopPanelServiceAndWaitInactive
)

func PanelDBRestoreStatusPath(cfg *config.Config) string {
	return filepath.Join(cfg.Panel.DataDir, panelDBRestoreStatusFile)
}

func ReadPanelDBRestoreStatus(cfg *config.Config) PanelDBRestoreStatus {
	status, err := readPanelDBRestoreStatus(cfg)
	if err != nil {
		return PanelDBRestoreStatus{Status: "unknown"}
	}
	return status
}

func readPanelDBRestoreStatus(cfg *config.Config) (PanelDBRestoreStatus, error) {
	status := PanelDBRestoreStatus{Status: "idle"}
	if cfg == nil {
		return status, nil
	}
	f, err := os.OpenFile(PanelDBRestoreStatusPath(cfg), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return status, nil
	}
	if err != nil {
		return status, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return status, err
	}
	if !info.Mode().IsRegular() {
		return status, errors.New("数据库恢复状态文件类型无效")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return status, err
	}
	if err := json.Unmarshal(data, &status); err != nil {
		return status, err
	}
	if status.ID == "" || strings.Trim(status.ID, "0123456789") != "" {
		return status, errors.New("数据库恢复状态缺少有效任务编号")
	}
	switch status.Status {
	case "running", "success", "rolled_back", "failed":
	default:
		return status, errors.New("数据库恢复状态无效")
	}
	if status.RequiresRecovery && status.Status != "failed" {
		return status, errors.New("数据库恢复状态仍需人工核对")
	}
	return status, nil
}

// PendingPanelDBRestorePath keeps the restarted daemon in maintenance while
// the restore worker checks health. An interrupted replacement remains gated.
func PendingPanelDBRestorePath(cfg *config.Config) string {
	status := ReconcilePanelDBRestoreStatus(cfg)
	if pending := pendingPanelDBRestorePath(cfg, status); pending != "" {
		return pending
	}
	if status.Status == "success" || status.Status == "rolled_back" {
		plan := filepath.Join(cfg.Panel.DataDir, "panel-db-restore-"+status.ID+".json")
		if accepted, _ := panelDBRestoreCommitted(cfg, plan, status.ID); !accepted {
			return plan
		}
	}
	return ""
}

// An old worker grants both phases with a terminal success. New workers grant
// startup hooks explicitly, then commit the result before ordinary work runs.
func PanelDBRestoreDecision(cfg *config.Config, planPath string, final bool) (bool, error) {
	status := ReconcilePanelDBRestoreStatus(cfg)
	if status.ID == "" || planPath != filepath.Join(cfg.Panel.DataDir, "panel-db-restore-"+status.ID+".json") {
		return false, errors.New("无法确认恢复计划的状态，请保留恢复文件并检查日志")
	}
	switch status.Status {
	case "success", "rolled_back":
		return panelDBRestoreCommitted(cfg, planPath, status.ID)
	case "running":
	default:
		return false, fmt.Errorf("恢复未获验收 (%s): %s", status.Status, status.Message)
	}
	var plan panelDBRestorePlan
	data, err := os.ReadFile(planPath)
	if err != nil || json.Unmarshal(data, &plan) != nil || plan.PlanPath != planPath || plan.ID != status.ID {
		// A successful worker may have finished and removed the plan since
		// the status read. Only its matching durable result permits progress.
		latest := ReadPanelDBRestoreStatus(cfg)
		if latest.ID == status.ID && (latest.Status == "success" || latest.Status == "rolled_back") {
			return panelDBRestoreCommitted(cfg, planPath, status.ID)
		}
		return false, errors.New("无法读取或核对数据库恢复计划")
	}
	return !final && plan.VerifyStartup && plan.StartupAuthorized, nil
}

func panelDBRestoreCommitted(cfg *config.Config, planPath, id string) (bool, error) {
	// A renamed status file is visible before the worker's directory sync
	// completes. The worker only removes the plan after that sync succeeds.
	_, err := os.Lstat(planPath)
	if err == nil {
		if !panelDBRestoreUnitInactive("ols-wpanel-db-restore-" + id + ".service") {
			return false, nil
		}
		_, err = os.Lstat(planPath)
		if err == nil {
			return false, errors.New("恢复任务已退出但仍留有验收计划，请核对恢复结果")
		}
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	// Unlink is visible before directory sync. The worker holds its exclusive
	// lock across that sync and any failure recorded in its place.
	release, err := lockPanelDatabase(cfg, syscall.LOCK_SH)
	if errors.Is(err, errPanelDatabaseBusy) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer release()
	latest := ReadPanelDBRestoreStatus(cfg)
	if latest.ID == id && (latest.Status == "success" || latest.Status == "rolled_back") {
		return true, nil
	}
	return false, errors.New("恢复结果已改变，请核对恢复状态")
}

func pendingPanelDBRestorePath(cfg *config.Config, status PanelDBRestoreStatus) string {
	if cfg == nil || cfg.Panel.DataDir == "" {
		return ""
	}
	// The plan is published first. Its presence must also protect a host
	// whose status was lost, corrupted or still belongs to the previous job.
	entries, err := os.ReadDir(cfg.Panel.DataDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return PanelDBRestoreStatusPath(cfg)
	}
	for _, entry := range entries {
		name := entry.Name()
		id := strings.TrimSuffix(strings.TrimPrefix(name, "panel-db-restore-"), ".json")
		if name == "panel-db-restore-"+id+".json" && id != "" && strings.Trim(id, "0123456789") == "" {
			return filepath.Join(cfg.Panel.DataDir, name)
		}
	}
	if status.Status == "unknown" {
		return PanelDBRestoreStatusPath(cfg)
	}
	if (status.Status == "running" || status.RequiresRecovery) && status.ID != "" && strings.Trim(status.ID, "0123456789") == "" {
		return filepath.Join(cfg.Panel.DataDir, "panel-db-restore-"+status.ID+".json")
	}
	return ""
}

func ReconcilePanelDBRestoreStatus(cfg *config.Config) PanelDBRestoreStatus {
	return reconcilePanelDBRestoreStatus(cfg, ReadPanelDBRestoreStatus(cfg))
}

func reconcilePanelDBRestoreStatus(cfg *config.Config, status PanelDBRestoreStatus) PanelDBRestoreStatus {
	if status.Status != "running" || status.ID == "" {
		return status
	}
	// The parent publishes running before dispatch, closing the CLI gate.
	// A status poll during that window must not declare that the job exited.
	updatedAt, err := time.Parse(time.RFC3339, status.UpdatedAt)
	if err == nil && time.Since(updatedAt) < panelDBRestoreHandoffGrace {
		return status
	}
	if !panelDBRestoreUnitInactive("ols-wpanel-db-restore-" + status.ID + ".service") {
		return status
	}
	if latest := ReadPanelDBRestoreStatus(cfg); latest.ID != status.ID || latest.Status != "running" {
		return latest
	}
	status.Status = "failed"
	status.RequiresRecovery = true
	status.Message = "面板数据库恢复任务意外中断，请检查面板状态后重试"
	status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = writePanelDBRestoreJSON(PanelDBRestoreStatusPath(cfg), status)
	return status
}

// PanelDBRestoreStatusForUI includes preparation before the durable worker
// status is published. The startup gate continues to use the durable status.
func PanelDBRestoreStatusForUI(cfg *config.Config) PanelDBRestoreStatus {
	if panelDBRestorePreparing.Load() {
		return PanelDBRestoreStatus{Status: "preparing"}
	}
	status, err := readPanelDBRestoreStatus(cfg)
	if err != nil {
		return PanelDBRestoreStatus{Status: "unknown"}
	}
	status = reconcilePanelDBRestoreStatus(cfg, status)
	if panelDBRestorePreparing.Load() {
		return PanelDBRestoreStatus{Status: "preparing"}
	}
	return status
}

func StartPanelDBRestore(cfg *config.Config, configPath, backupPath, requestID string) (PanelDBRestoreStatus, error) {
	if cfg == nil {
		return PanelDBRestoreStatus{}, errors.New("面板配置不可用")
	}
	if !panelLifecycleMu.TryLock() {
		return PanelDBRestoreStatus{}, errors.New("已有面板维护操作正在执行")
	}
	defer panelLifecycleMu.Unlock()
	panelDBRestorePreparing.Store(true)
	defer panelDBRestorePreparing.Store(false)
	releaseOperations, err := panelOperations.beginUpdate()
	if err != nil {
		return PanelDBRestoreStatus{}, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			releaseOperations()
		}
	}()
	if PendingPanelInstallRepairPath(cfg) != "" {
		return PanelDBRestoreStatus{}, errPanelDatabaseBusy
	}
	if SnapshotPanelUpdateStatus().Running {
		return PanelDBRestoreStatus{}, errors.New("面板正在更新，请稍后再恢复")
	}
	if err := checkNoPendingRollbackPlan(rollbackPlanPath(cfg)); err != nil {
		return PanelDBRestoreStatus{}, err
	}
	if pending := PendingPanelDBRestorePath(cfg); pending != "" {
		return PanelDBRestoreStatus{}, errors.New("已有面板数据库恢复正在执行或等待人工处理")
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return PanelDBRestoreStatus{}, errors.New("systemd-run 不可用，无法安全恢复面板数据库")
	}
	configPath, err = filepath.Abs(configPath)
	if err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("无法解析面板配置文件路径: %w", err)
	}
	executable, err := os.Executable()
	if err != nil {
		return PanelDBRestoreStatus{}, err
	}
	releaseDB, err := lockPanelDatabase(cfg, syscall.LOCK_EX)
	if err != nil {
		return PanelDBRestoreStatus{}, err
	}
	defer releaseDB()
	inputs, err := os.MkdirTemp(cfg.Panel.DataDir, ".panel-db-restore-input-")
	if err != nil {
		return PanelDBRestoreStatus{}, err
	}
	defer func() {
		if !handedOff {
			_ = os.RemoveAll(inputs)
		}
	}()
	selected := filepath.Join(inputs, "selected.db")
	if err := replacePanelFileAtomically(backupPath, selected, 0600); err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("暂存所选备份失败: %w", err)
	}
	if err := database.VerifyPanelDBBackup(selected); err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("%w，备份校验失败: %w", ErrInvalidPanelDBRestoreBackup, err)
	}
	version, err := database.DBBackupSchemaVersion(selected)
	if err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("%w，读取备份版本失败: %w", ErrInvalidPanelDBRestoreBackup, err)
	}
	if version != "" && CompareVersions(version, database.LatestVersion()) > 0 {
		return PanelDBRestoreStatus{}, fmt.Errorf("%w，备份来自更高版本的 OLS WPanel", ErrInvalidPanelDBRestoreBackup)
	}

	backupDir := filepath.Join(cfg.Panel.BackupDir, "panel-db")
	safeBackup, err := database.BackupDatabase(backupDir)
	if err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("恢复前安全备份失败: %w", err)
	}
	safeInput := filepath.Join(inputs, filepath.Base(safeBackup))
	if err := replacePanelFileAtomically(safeBackup, safeInput, 0600); err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("暂存恢复前安全备份失败: %w", err)
	}
	if err := database.VerifyPanelDBBackup(safeInput); err != nil {
		return PanelDBRestoreStatus{}, fmt.Errorf("暂存恢复前安全备份校验失败: %w", err)
	}

	id := fmt.Sprintf("%d", time.Now().UnixNano())
	planPath := filepath.Join(cfg.Panel.DataDir, "panel-db-restore-"+id+".json")
	status := PanelDBRestoreStatus{ID: id, RequestID: requestID, Status: "running", Message: "面板数据库恢复中", SafeBackupName: filepath.Base(safeBackup), UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
	plan := panelDBRestorePlan{ID: id, RequestID: requestID, DBPath: cfg.SQLite.Path, BackupPath: selected, SafeBackup: safeInput, StatusPath: PanelDBRestoreStatusPath(cfg), PlanPath: planPath, HealthURL: healthURL(cfg), InputDir: inputs, VerifyStartup: true}
	if err := writePanelDBRestoreJSON(planPath, plan); err != nil {
		return PanelDBRestoreStatus{}, err
	}
	if err := writePanelDBRestoreJSON(plan.StatusPath, status); err != nil {
		_ = os.Remove(planPath)
		return PanelDBRestoreStatus{}, err
	}

	// The published running status bars new CLI writers until the child takes
	// its own lock, with the daemon writer admission still closed.
	releaseDB()
	unit := "ols-wpanel-db-restore-" + id
	handOff := func() {
		handedOff = true
		inactive := panelDBRestoreUnitInactive
		panelOperations.resumeAfterRestoreIf(func() bool {
			result := ReadPanelDBRestoreStatus(cfg)
			if result.ID != id || result.Status != "failed" || !result.DatabaseUntouched {
				return false
			}
			_, err := os.Lstat(planPath)
			return errors.Is(err, os.ErrNotExist) && inactive(unit+".service")
		})
	}
	if err := panelDBRestoreCommand("systemd-run", "--unit", unit, "--collect", "--property", "Type=exec", "--property", "KillMode=process", executable, "--config", configPath, "--panel-db-restore-plan", planPath); err != nil {
		if current := ReadPanelDBRestoreStatus(cfg); current.ID != id || current.Status != "running" || !panelDBRestoreUnitInactive(unit+".service") {
			handOff()
			return PanelDBRestoreStatus{}, fmt.Errorf("%w: %w", ErrPanelDBRestoreHandoffUnknown, err)
		}
		status.Status, status.Message, status.UpdatedAt = "failed", "无法启动独立恢复任务", time.Now().UTC().Format(time.RFC3339)
		_ = writePanelDBRestoreJSON(plan.StatusPath, status)
		_ = os.Remove(planPath)
		return PanelDBRestoreStatus{}, fmt.Errorf("启动独立恢复任务失败: %w", err)
	}
	// The independent unit will stop this process before replacing SQLite. Keep
	// admission closed even after returning the HTTP response.
	handOff()
	return status, nil
}

func RunPanelDBRestorePlan(cfg *config.Config, planPath string) error {
	if cfg == nil || !exactAbsolutePath(planPath) || filepath.Dir(planPath) != cfg.Panel.DataDir {
		return fmt.Errorf("restore plan path does not match the configured data directory")
	}
	uid := uint32(os.Geteuid())
	if err := validateOwnedDirectory(cfg.Panel.DataDir, uid); err != nil {
		return err
	}
	// The worker owns the plan, status and staged inputs only after it holds
	// the database lock. A duplicate invocation must not clean up for it.
	unlock, err := lockPanelDatabase(cfg, syscall.LOCK_EX)
	if err != nil {
		return fmt.Errorf("无法取得面板数据库恢复锁: %w", err)
	}
	defer unlock()
	if err := validateOwnedRegularFile(planPath, uid, 0o077); err != nil {
		return err
	}
	data, err := os.ReadFile(planPath)
	if err != nil {
		return err
	}
	var plan panelDBRestorePlan
	if err := json.Unmarshal(data, &plan); err != nil {
		return err
	}
	if plan.PlanPath != planPath || plan.PlanPath != filepath.Join(cfg.Panel.DataDir, "panel-db-restore-"+plan.ID+".json") ||
		plan.StatusPath != PanelDBRestoreStatusPath(cfg) || plan.HealthURL != healthURL(cfg) || plan.DBPath != cfg.SQLite.Path {
		return fmt.Errorf("restore plan does not match the configured panel")
	}
	status := ReadPanelDBRestoreStatus(cfg)
	if status.Status != "running" || status.ID != plan.ID || plan.StartupAuthorized {
		return errors.New("恢复计划未获执行授权，请核对已有恢复结果")
	}
	keepInputs := false
	replaceAttempted := false
	defer func() {
		if !replaceAttempted {
			_ = os.Remove(plan.PlanPath)
			_ = syncDirectory(filepath.Dir(plan.PlanPath))
		}
	}()
	if plan.InputDir != "" {
		defer func() {
			if keepInputs {
				log.Printf("面板数据库恢复文件保留在 %s", plan.InputDir)
				return
			}
			_ = os.Remove(plan.BackupPath)
			_ = os.Remove(plan.SafeBackup)
			_ = os.Remove(plan.InputDir)
		}()
	}

	fail := func(message string) error {
		keepInputs = true
		_ = writePanelDBRestoreJSON(plan.StatusPath, PanelDBRestoreStatus{ID: plan.ID, RequestID: plan.RequestID, Status: "failed", Message: message, DatabaseUntouched: !replaceAttempted, RequiresRecovery: replaceAttempted, SafeBackupName: filepath.Base(plan.SafeBackup), UpdatedAt: time.Now().UTC().Format(time.RFC3339)})
		return errors.New(message)
	}
	finish := func(status, message string) error {
		err := writePanelDBRestoreJSON(plan.StatusPath, PanelDBRestoreStatus{ID: plan.ID, RequestID: plan.RequestID, Status: status, Message: message, SafeBackupName: filepath.Base(plan.SafeBackup), UpdatedAt: time.Now().UTC().Format(time.RFC3339)})
		if err == nil {
			err = os.Remove(plan.PlanPath)
		}
		if err == nil {
			err = syncDirectory(filepath.Dir(plan.PlanPath))
		}
		if err == nil {
			return nil
		}
		message = "无法保存面板数据库恢复结果，恢复文件已保留，请人工核对: " + err.Error()
		if stopErr := panelDBRestoreStopAndWait(panelRollbackStopTimeout); stopErr != nil {
			message += "。无法确认面板已停止: " + stopErr.Error()
		}
		return fail(message)
	}
	if err := validatePanelDBRestoreInputs(cfg, plan, uid); err != nil {
		return fail("恢复输入校验失败，未替换数据库: " + err.Error())
	}
	if err := panelDBRestoreStopAndWait(panelRollbackStopTimeout); err != nil {
		return fail("停止面板服务失败，数据库未替换")
	}
	replaceAttempted = true
	if err := restoreDBFile(cfg, plan.BackupPath); err != nil {
		return fail("替换面板数据库失败，面板保持停止，恢复前安全备份已保留: " + err.Error())
	}
	startupAuthorized, startErr := startPanelForDBRestore(plan)
	if startErr == nil {
		return finish("success", "面板数据库恢复成功")
	}

	// A failed health check does not mean that the restored process has exited.
	// Never overwrite its database or remove live WAL files unless stop succeeds.
	if err := panelDBRestoreStopAndWait(panelRollbackStopTimeout); err != nil {
		return fail("恢复后的面板无法正常启动，且停止服务失败；未覆盖正在使用的数据库，恢复前安全备份已保留，请人工处理")
	}
	if startupAuthorized {
		// Startup hooks may have changed host files. Rolling back SQLite alone
		// could leave it inconsistent with those changes.
		return fail("数据库已替换，但面板启动验收失败。服务已停止，恢复前安全备份已保留，请检查启动日志与主机配置: " + startErr.Error())
	}
	if err := restoreDBFile(cfg, plan.SafeBackup); err != nil {
		return fail("恢复后的面板无法正常启动，恢复安全备份也失败，请人工处理: " + err.Error())
	}
	if _, err := startPanelForDBRestore(plan); err != nil {
		if stopErr := panelDBRestoreStopAndWait(panelRollbackStopTimeout); stopErr != nil {
			return fail("安全备份已复制回去，但无法确认面板已停止，请人工处理: " + stopErr.Error())
		}
		return fail("恢复后的面板无法正常启动；安全备份已复制回去，但面板仍未恢复健康，请人工处理")
	}
	return finish("rolled_back", "所选备份恢复失败，已自动恢复操作前的面板数据库")
}

func startPanelForDBRestore(plan panelDBRestorePlan) (startupAuthorized bool, err error) {
	plan.VerifyStartup = true
	plan.StartupAuthorized = false
	if err := writePanelDBRestoreJSON(plan.PlanPath, plan); err != nil {
		return false, err
	}
	if err := panelDBRestoreCommand("systemctl", "start", "ols-wpanel"); err != nil {
		return false, err
	}
	if err := panelDBRestoreWaitHealth(plan.HealthURL, time.Minute); err != nil {
		return false, err
	}
	// A failed directory sync can follow a successful rename. From the
	// moment publication is attempted, hooks may have changed host files.
	plan.StartupAuthorized = true
	if err := writePanelDBRestoreJSON(plan.PlanPath, plan); err != nil {
		return true, err
	}
	return true, panelDBRestoreWaitHealth(strings.TrimSuffix(plan.HealthURL, "/healthz")+"/readyz", 5*time.Minute)
}

func validatePanelDBRestoreInputs(cfg *config.Config, plan panelDBRestorePlan, uid uint32) error {
	dir := plan.InputDir
	if dir == "" {
		dir = filepath.Join(cfg.Panel.BackupDir, "panel-db")
	} else if !exactAbsolutePath(dir) || filepath.Dir(dir) != cfg.Panel.DataDir ||
		!strings.HasPrefix(filepath.Base(dir), ".panel-db-restore-input-") || plan.BackupPath != filepath.Join(dir, "selected.db") {
		return fmt.Errorf("restore input directory identity is invalid")
	}
	if err := validateOwnedDirectory(dir, uid); err != nil {
		return err
	}
	for _, path := range []string{plan.BackupPath, plan.SafeBackup} {
		if !exactAbsolutePath(path) || filepath.Dir(path) != dir || path == plan.DBPath {
			return fmt.Errorf("restore backup path identity is invalid")
		}
		if err := validateOwnedRegularFile(path, uid, 0o077); err != nil {
			return err
		}
		if err := database.VerifyPanelDBBackup(path); err != nil {
			return err
		}
	}
	return nil
}

func waitPanelDBRestoreHealth(rawURL string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if last = panelDBRestoreHealthCheck(rawURL); last == nil {
			return nil
		}
		if panelDBRestoreUnitInactive("ols-wpanel.service") {
			return fmt.Errorf("面板服务已退出: %w", last)
		}
		time.Sleep(time.Second)
	}
	return last
}

func writePanelDBRestoreJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".panel-db-status-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}
