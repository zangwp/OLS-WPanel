package executor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/zangwp/OLS-WPanel/internal/config"
)

var errPanelDatabaseBusy = errors.New("面板数据库正在维护或有独立任务使用，请稍后重试")

// AcquirePanelDBWriter permits short-lived CLI database users to run together.
// Replacement workers take the exclusive lock. The main service instead
// releases its database connection by stopping before replacement.
func AcquirePanelDBWriter(cfg *config.Config) (func(), error) {
	release, err := lockPanelDatabase(cfg, syscall.LOCK_SH)
	if err != nil {
		return nil, err
	}
	if err := checkNoPendingRollbackPlan(rollbackPlanPath(cfg)); err != nil || PendingPanelInstallRepairPath(cfg) != "" || pendingPanelDBRestorePath(cfg, ReadPanelDBRestoreStatus(cfg)) != "" {
		release()
		return nil, errPanelDatabaseBusy
	}
	return release, nil
}

// The shell repair installer holds the DB writer lock and publishes this marker
// across candidate health verification. A crashed installer leaves the gate closed.
func PendingPanelInstallRepairPath(cfg *config.Config) string {
	if cfg == nil || cfg.SQLite.Path == "" {
		return ""
	}
	path := cfg.SQLite.Path + ".install-repair.pending"
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return path
}

func lockPanelDatabase(cfg *config.Config, operation int) (func(), error) {
	if cfg == nil || !exactAbsolutePath(cfg.SQLite.Path) {
		return nil, fmt.Errorf("database maintenance lock requires an exact database path")
	}
	dir := filepath.Dir(cfg.SQLite.Path)
	uid := uint32(os.Geteuid())
	if err := validateOwnedDirectory(dir, uid); err != nil {
		return nil, fmt.Errorf("database lock directory: %w", err)
	}
	path := cfg.SQLite.Path + ".maintenance.lock"
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || stat.Uid != uid || stat.Nlink != 1 {
		_ = file.Close()
		return nil, fmt.Errorf("database maintenance lock identity is unsafe")
	}
	if err := syscall.Flock(fd, operation|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errPanelDatabaseBusy
		}
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}
