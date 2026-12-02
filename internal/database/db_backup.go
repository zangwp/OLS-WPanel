package database

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/sqlitefile"
)

// BackupDatabase checks the VACUUM INTO snapshot before publishing that same file.
func BackupDatabase(backupDir string) (string, error) {
	return backupDatabaseAt(backupDir, time.Now(), syncBackupDirectory)
}

func backupDatabaseAt(backupDir string, now time.Time, syncDir func(string) error) (string, error) {
	if backupDir == "" {
		return "", errors.New("备份目录为空")
	}
	if err := ensureBackupDirectory(filepath.Clean(backupDir), syncDir); err != nil {
		return "", fmt.Errorf("创建备份目录失败: %w", err)
	}

	staged, lock, err := acquireBackupStage(backupDir)
	if err != nil {
		return "", fmt.Errorf("准备面板备份暂存文件失败: %w", err)
	}
	defer lock.Close()
	file, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", fmt.Errorf("创建备份临时文件失败: %w", err)
	}
	defer os.Remove(staged)
	if err := file.Close(); err != nil {
		return "", err
	}
	if _, err := DB.Exec("VACUUM INTO ?", staged); err != nil {
		return "", fmt.Errorf("VACUUM INTO 失败: %w", err)
	}
	if err := VerifyDBBackup(staged); err != nil {
		return "", err
	}
	snapshot, err := os.OpenFile(staged, os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	if err := errors.Join(snapshot.Sync(), snapshot.Close()); err != nil {
		return "", fmt.Errorf("写入备份文件失败: %w", err)
	}
	prefix := "panel_" + now.Format("20060102_150405")
	next, err := nextBackupSequence(backupDir, prefix)
	if err != nil {
		return "", err
	}
	for collision := next; collision < 10000; collision++ {
		name := prefix + ".db"
		if collision > 0 {
			name = fmt.Sprintf("%s_%09d.db", prefix, collision)
		}
		candidate := filepath.Join(backupDir, name)
		if err := os.Link(staged, candidate); os.IsExist(err) {
			continue
		} else if err != nil {
			return "", fmt.Errorf("发布备份文件失败: %w", err)
		}
		if err := syncDir(backupDir); err != nil {
			return "", fmt.Errorf("备份文件已创建，无法确认目录已写入磁盘: %w", err)
		}
		return candidate, nil
	}
	return "", fmt.Errorf("同一时间的备份文件过多，请稍后重试")
}

// Continue after the newest sequence even if retention removed earlier names.
func nextBackupSequence(dir, prefix string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	next := 0
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".db")
		if !ok {
			continue
		}
		if name == prefix {
			next = max(next, 1)
		}
		digits, ok := strings.CutPrefix(name, prefix+"_")
		if !ok || len(digits) != 9 {
			continue
		}
		if n, err := strconv.ParseUint(digits, 10, 32); err == nil && n < 10000 {
			next = max(next, int(n)+1)
		}
	}
	return next, nil
}

func ensureBackupDirectory(dir string, syncDir func(string) error) error {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s 不是目录", dir)
		}
		// A preceding attempt may have created this directory and then failed
		// to flush its entry. Retry that flush before trusting the directory.
		return syncDir(filepath.Dir(dir))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		return err
	}
	if err := ensureBackupDirectory(parent, syncDir); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(parent)
}

func syncBackupDirectory(dir string) error {
	// The deployed panel runs on Linux. Windows cannot flush an os.Open directory handle.
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// DBBackupInfo describes a panel database backup file.
type DBBackupInfo struct {
	Filename   string `json:"filename"`
	Size       int64  `json:"size"`
	SizeText   string `json:"size_text"`
	CreatedAt  string `json:"created_at"`
	modifiedAt time.Time
}

// ListDBBackups lists panel database backups from newest to oldest.
func ListDBBackups(backupDir string) ([]DBBackupInfo, error) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []DBBackupInfo{}, nil
		}
		return nil, err
	}

	var backups []DBBackupInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "panel_") || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			continue
		}
		// Backups created in the same second may include a suffix: panel_20260107_023000_000000001.db.
		name := strings.TrimPrefix(e.Name(), "panel_")
		name = strings.TrimSuffix(name, ".db")
		displayTime := name
		dateName := name
		if parts := strings.SplitN(name, "_", 3); len(parts) == 3 {
			dateName = parts[0] + "_" + parts[1]
		}
		if t, err := time.Parse("20060102_150405", dateName); err == nil {
			displayTime = t.Format("2006-01-02 15:04:05")
		}

		backups = append(backups, DBBackupInfo{
			Filename:   e.Name(),
			Size:       info.Size(),
			SizeText:   formatDBSize(info.Size()),
			CreatedAt:  displayTime,
			modifiedAt: info.ModTime(),
		})
	}

	sort.Slice(backups, func(i, j int) bool {
		// Filenames use the host's local time, which can move backwards
		// after a timezone change or at the end of daylight saving time.
		if !backups[i].modifiedAt.Equal(backups[j].modifiedAt) {
			return backups[i].modifiedAt.After(backups[j].modifiedAt)
		}
		return backups[i].Filename > backups[j].Filename
	})

	if backups == nil {
		backups = []DBBackupInfo{}
	}
	return backups, nil
}

// CleanupOldDBBackups retains the newest keepCount backups.
func CleanupOldDBBackups(backupDir string, keepCount int) int {
	backups, err := ListDBBackups(backupDir)
	if err != nil || len(backups) <= keepCount {
		return 0
	}

	removed := 0
	for i := keepCount; i < len(backups); i++ {
		path := filepath.Join(backupDir, backups[i].Filename)
		if os.Remove(path) == nil {
			removed++
		}
	}
	return removed
}

// RestoreDBBackupPath returns the full path of an existing backup.
func RestoreDBBackupPath(backupDir, filename string) (string, error) {
	// Reject path traversal.
	clean := filepath.Clean(filename)
	if clean != filename || strings.Contains(clean, "/") || strings.Contains(clean, "\\") {
		return "", fmt.Errorf("非法文件名")
	}
	if !strings.HasPrefix(clean, "panel_") || !strings.HasSuffix(clean, ".db") {
		return "", fmt.Errorf("非法备份文件名")
	}

	fullPath := filepath.Join(backupDir, clean)
	if info, err := os.Lstat(fullPath); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "", fmt.Errorf("备份文件不存在")
	}
	return fullPath, nil
}

// VerifyDBBackup checks backup integrity with PRAGMA integrity_check.
func VerifyDBBackup(backupPath string) error {
	return verifyDBBackup(backupPath, false)
}

func VerifyPanelDBBackup(backupPath string) error {
	return verifyDBBackup(backupPath, true)
}

func openReadOnlyBackup(backupPath string) (*sql.DB, error) {
	info, err := os.Lstat(backupPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, fmt.Errorf("备份必须为非空普通文件")
	}
	return sqlitefile.Open(backupPath, sqlitefile.ReadOnlyQuery)
}

func verifyDBBackup(backupPath string, requirePanelSchema bool) error {
	db, err := openReadOnlyBackup(backupPath)
	if err != nil {
		return fmt.Errorf("打开备份文件失败: %w", err)
	}
	defer db.Close()

	var result string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("完整性校验执行失败: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("备份文件损坏: %s", result)
	}
	if requirePanelSchema {
		return verifyCorePanelTables(db)
	}
	return nil
}

func verifyCorePanelTables(db *sql.DB) error {
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('admin_users','websites','security_settings')`).Scan(&tables); err != nil {
		return err
	}
	if tables != 3 {
		return fmt.Errorf("备份缺少面板核心表")
	}
	return nil
}

// DBBackupSchemaVersion returns the recorded panel schema version. An empty
// value is allowed for legacy databases that predate schema_version.
func DBBackupSchemaVersion(backupPath string) (string, error) {
	db, err := openReadOnlyBackup(backupPath)
	if err != nil {
		return "", err
	}
	defer db.Close()
	var exists int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_version'`).Scan(&exists); err != nil {
		return "", err
	}
	if exists == 0 {
		return "", nil
	}
	var version string
	if err := db.QueryRow(`SELECT version FROM schema_version ORDER BY updated_at DESC,rowid DESC LIMIT 1`).Scan(&version); err != nil && err != sql.ErrNoRows {
		return "", err
	}
	return version, nil
}

func formatDBSize(size int64) string {
	const (
		KB = 1024
		MB = KB * 1024
	)
	switch {
	case size >= MB:
		return fmt.Sprintf("%.1f MB", float64(size)/float64(MB))
	case size >= KB:
		return fmt.Sprintf("%.1f KB", float64(size)/float64(KB))
	default:
		return fmt.Sprintf("%d B", size)
	}
}
