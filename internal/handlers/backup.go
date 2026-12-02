package handlers

import (
	"database/sql"
	"errors"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/executor"
	"github.com/zangwp/OLS-WPanel/internal/models"

	"github.com/gin-gonic/gin"
)

type BackupHandler struct{}

var mysqlIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
var fileBackupStorageRoot = config.DefaultBackupDir
var acquireFileBackupOperationLock = executor.AcquireFileBackupOperationLock

func dbBackupRoot() string {
	if config.AppConfig != nil && strings.TrimSpace(config.AppConfig.Panel.BackupDir) != "" {
		return config.AppConfig.Panel.BackupDir
	}
	return config.DefaultBackupDir
}

func backupPathWithin(basePath, targetPath string) bool {
	base, err := resolvePathForAccess(basePath)
	if err != nil {
		return false
	}
	target, err := resolvePathForAccess(targetPath)
	if err != nil {
		return false
	}
	base = filepath.Clean(base)
	target = filepath.Clean(target)
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func siteDBBackupPath(site *models.Website, filename string) (string, bool) {
	backupDir := filepath.Join(dbBackupRoot(), site.Domain, "db")
	filePath := filepath.Clean(filepath.Join(backupDir, filename))
	return filePath, backupPathWithin(backupDir, filePath)
}

func siteFileBackupPath(site *models.Website, filename string) (string, bool) {
	backupDir := filepath.Join(fileBackupStorageRoot, site.Domain, "files")
	filePath := filepath.Clean(filepath.Join(backupDir, filename))
	return filePath, backupPathWithin(backupDir, filePath)
}

// Keep one descriptor from validation through streaming, including Range requests.
func serveBackupFile(c *gin.Context, path, downloadName string) {
	c.Header("Cache-Control", "private, no-store")
	root, err := openManagedFileRoot(filepath.Dir(path))
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份文件不存在"))
		return
	}
	defer root.Close()
	name := filepath.Base(path)
	listed, err := root.Lstat(name)
	if err != nil || !listed.Mode().IsRegular() {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份文件不存在"))
		return
	}
	file, err := openCheckedRegularFile(root, name, listed)
	if errors.Is(err, errFileMutationChanged) {
		c.JSON(http.StatusConflict, models.ErrorResponse("备份文件已变化，请刷新后重试"))
		return
	}
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份文件不存在"))
		return
	}
	defer file.Close()
	c.Header("Content-Type", "application/octet-stream")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": downloadName}))
	http.ServeContent(c.Writer, c.Request, downloadName, listed.ModTime(), file)
}

func (h *BackupHandler) List(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	db := database.GetDB()
	rows, err := db.QueryContext(c.Request.Context(), `SELECT id, site_id, filename, file_size, db_name, auto, transport_status, transport_message, created_at
		FROM db_backups WHERE site_id = ? ORDER BY created_at DESC`, id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("查询失败"))
		return
	}
	defer rows.Close()

	var backups []models.DBBackup
	for rows.Next() {
		var b models.DBBackup
		var auto int
		if err := rows.Scan(&b.ID, &b.SiteID, &b.Filename, &b.FileSize, &b.DBName, &auto,
			&b.TransportStatus, &b.TransportMessage, &b.CreatedAt); err != nil {
			log.Printf("读取数据库备份列表失败 site=%d: %v", id, err)
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("读取数据库备份列表失败"))
			return
		}
		b.Auto = auto == 1
		backups = append(backups, b)
	}
	if err := rows.Err(); err != nil {
		log.Printf("读取数据库备份列表失败 site=%d: %v", id, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("读取数据库备份列表失败"))
		return
	}
	if backups == nil {
		backups = []models.DBBackup{}
	}
	c.JSON(http.StatusOK, models.SuccessResponse(backups))
}

func (h *BackupHandler) Create(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}
	payload := &executor.CreateBackupPayload{Site: site, Auto: false}
	task, ok := enqueueTask(c, executor.TaskCreateBackup, payload)
	if !ok {
		return
	}
	result := <-task.ResultCh
	if result.Success {
		c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": result.Message}))
	} else {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(result.Message))
	}
}

func (h *BackupHandler) Delete(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	bid, _ := strconv.Atoi(c.Param("bid"))

	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	db := database.GetDB()
	var filename string
	err := db.QueryRow("SELECT filename FROM db_backups WHERE id = ? AND site_id = ?", bid, id).Scan(&filename)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份记录不存在"))
		return
	}
	filePath, ok := siteDBBackupPath(site, filename)
	if !ok {
		c.JSON(http.StatusForbidden, models.ErrorResponse("备份路径越权"))
		return
	}
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		log.Printf("删除数据库备份失败 path=%s: %v", filePath, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("删除备份文件失败"))
		return
	}
	if _, err := db.Exec("DELETE FROM db_backups WHERE id = ? AND site_id = ?", bid, id); err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("删除备份记录失败"))
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "已删除"}))
}

func (h *BackupHandler) Download(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	bid, _ := strconv.Atoi(c.Param("bid"))

	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	db := database.GetDB()
	var filename string
	err := db.QueryRow("SELECT filename FROM db_backups WHERE id = ? AND site_id = ?", bid, id).Scan(&filename)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份记录不存在"))
		return
	}

	filePath, ok := siteDBBackupPath(site, filename)
	if !ok {
		c.JSON(http.StatusForbidden, models.ErrorResponse("备份路径越权"))
		return
	}
	serveBackupFile(c, filePath, filename)
}

func (h *BackupHandler) Restore(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	bid, _ := strconv.Atoi(c.Param("bid"))

	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}
	if rejectIfAIDevelopmentAccessActive(c, id) {
		return
	}

	db := database.GetDB()
	var filename string
	err := db.QueryRow("SELECT filename FROM db_backups WHERE id = ? AND site_id = ?", bid, id).Scan(&filename)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份记录不存在"))
		return
	}

	filePath, ok := siteDBBackupPath(site, filename)
	if !ok {
		c.JSON(http.StatusForbidden, models.ErrorResponse("备份路径越权"))
		return
	}
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		var remoteEnabled int
		database.GetDB().QueryRow("SELECT enabled FROM remote_backup_settings WHERE id = 1").Scan(&remoteEnabled)
		if remoteEnabled == 1 {
			c.JSON(http.StatusNotFound, models.ErrorResponse("该备份已同步至远程服务器，本地文件已按设置删除。请从远程服务器下载后上传恢复。"))
		} else {
			c.JSON(http.StatusNotFound, models.ErrorResponse("备份文件不存在，可能已被清理"))
		}
		return
	}

	payload := &executor.RestoreBackupPayload{Site: site, Filename: filename}
	task, queued := enqueueTask(c, executor.TaskRestoreBackup, payload)
	if !queued {
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"async":   true,
		"message": "数据库恢复任务已开始",
		"task_id": task.ID,
		"status":  task.Status,
	}))
}

func (h *BackupHandler) UploadRestore(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}
	if rejectIfAIDevelopmentAccessActive(c, id) {
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请选择备份文件"))
		return
	}
	ext := strings.ToLower(filepath.Ext(file.Filename))
	if ext != ".gz" && ext != ".sql" && ext != ".zip" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("仅支持 .sql / .sql.gz / .zip 格式"))
		return
	}

	tmpFile, err := os.CreateTemp("", "olswpanel_upload_*"+ext)
	if err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("创建临时文件失败"))
		return
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	if err := c.SaveUploadedFile(file, tmpPath); err != nil {
		os.Remove(tmpPath)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("上传失败"))
		return
	}

	payload := &executor.RestoreBackupPayload{Site: site, FilePath: tmpPath, RemoveFileAfter: true}
	task, queued := enqueueTask(c, executor.TaskRestoreBackup, payload)
	if !queued {
		os.Remove(tmpPath)
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"async":   true,
		"message": "数据库恢复任务已开始",
		"task_id": task.ID,
		"status":  task.Status,
	}))
}

func (h *BackupHandler) DownloadFileBackup(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	bid, _ := strconv.Atoi(c.Param("bid"))

	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	db := database.GetDB()
	var filename string
	err := db.QueryRow("SELECT filename FROM file_backups WHERE id = ? AND site_id = ?", bid, id).Scan(&filename)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份记录不存在"))
		return
	}

	filePath, ok := siteFileBackupPath(site, filename)
	if !ok {
		c.JSON(http.StatusForbidden, models.ErrorResponse("备份路径越权"))
		return
	}
	serveBackupFile(c, filePath, filename)
}

func (h *BackupHandler) DeleteFileBackup(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	bid, _ := strconv.Atoi(c.Param("bid"))
	ctx := c.Request.Context()
	backupLock, err := acquireFileBackupOperationLock(ctx)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, models.ErrorResponse("无法取得文件备份操作锁，删除未执行，请稍后重试"))
		return
	}
	defer backupLock.Close()

	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	db := database.GetDB()
	var filename, mode string
	err = db.QueryRowContext(ctx, "SELECT filename, mode FROM file_backups WHERE id = ? AND site_id = ?", bid, id).Scan(&filename, &mode)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("备份记录不存在"))
		return
	}

	filePath, ok := siteFileBackupPath(site, filename)
	if !ok {
		c.JSON(http.StatusForbidden, models.ErrorResponse("备份路径越权"))
		return
	}
	if mode == "full" {
		var newestID int
		err := db.QueryRowContext(ctx, `SELECT id FROM file_backups WHERE site_id = ? AND mode = 'full'
			ORDER BY created_at DESC, id DESC LIMIT 1`, id).Scan(&newestID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("无法确认当前全量基线，删除未执行"))
			return
		}
		if newestID == bid {
			// Invalidate the cutoff before explicitly deleting its baseline
			// record, including in remote mode: switching back to local-only
			// storage must not attach this cutoff to an older retained full.
			// Automatic remote-only cache removal retains the record and stamp.
			stampPath, ok := siteFileBackupPath(site, ".last_backup.stamp")
			if !ok {
				c.JSON(http.StatusForbidden, models.ErrorResponse("备份时间戳路径越权，删除未执行"))
				return
			}
			if err := os.Remove(stampPath); err != nil && !os.IsNotExist(err) {
				c.JSON(http.StatusInternalServerError, models.ErrorResponse("无法重置增量基线，删除未执行"))
				return
			}
		}
	}
	if ctx.Err() != nil {
		c.JSON(http.StatusServiceUnavailable, models.ErrorResponse("删除请求已取消，备份文件及记录已保留"))
		return
	}
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		log.Printf("删除文件备份失败 path=%s: %v", filePath, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("删除备份文件失败"))
		return
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM file_backups WHERE id = ? AND site_id = ?", bid, id); err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("删除备份记录失败"))
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "已删除"}))
}

func (h *BackupHandler) RestoreStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站编号"))
		return
	}
	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	if executor.GlobalQueue == nil {
		c.JSON(http.StatusServiceUnavailable, models.ErrorResponse("任务队列暂不可用，无法核对数据库恢复状态"))
		return
	}
	taskID := strings.TrimSpace(c.Param("task_id"))
	task, ok := lookupBackupRestoreTask(taskID)
	if !ok || task == nil || task.Type != executor.TaskRestoreBackup || task.SiteID != site.ID {
		c.JSON(http.StatusNotFound, models.ErrorResponse("恢复任务不存在"))
		return
	}

	message := "数据库恢复等待中"
	success := false
	switch task.Status {
	case executor.TaskStatusWaiting:
	case executor.TaskStatusRunning:
		message = "数据库恢复中"
	case executor.TaskStatusSuccess, executor.TaskStatusFailed:
		if task.Result == nil || task.Result.Success != (task.Status == executor.TaskStatusSuccess) {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("无法核对数据库恢复结果，请稍后重试"))
			return
		}
		message = task.Result.Message
		success = task.Result.Success
	default:
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("无法核对数据库恢复状态，请稍后重试"))
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"task_id": task.ID,
		"status":  task.Status,
		"success": success,
		"message": message,
	}))
}

func (h *BackupHandler) GetSettings(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id, _ := strconv.Atoi(c.Param("id"))
	db := database.GetDB()
	var enabled, keepCount int
	err := db.QueryRow("SELECT enabled, keep_count FROM backup_settings WHERE site_id = ?", id).Scan(&enabled, &keepCount)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusOK, models.SuccessResponse(models.BackupSettings{Enabled: false, KeepCount: 7}))
		return
	}
	if err != nil {
		log.Printf("读取网站备份设置失败 site=%d: %v", id, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("备份设置读取失败"))
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(models.BackupSettings{Enabled: enabled == 1, KeepCount: keepCount}))
}

func (h *BackupHandler) UpdateSettings(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var req models.BackupSettings
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数错误"))
		return
	}
	if req.KeepCount < 1 {
		req.KeepCount = 1
	}
	if req.KeepCount > 30 {
		req.KeepCount = 30
	}
	// SaveBackupPolicy may need to compensate a failed Cron render from a
	// snapshot of this same row. Serialize the legacy single-site endpoint so
	// compensation can never overwrite a setting accepted concurrently.
	cronMutationMu.Lock()
	defer cronMutationMu.Unlock()
	enabledVal := 0
	if req.Enabled {
		enabledVal = 1
	}
	db := database.GetDB()
	if _, err := db.Exec(`INSERT INTO backup_settings (site_id, enabled, keep_count) VALUES (?, ?, ?)
		ON CONFLICT(site_id) DO UPDATE SET enabled = ?, keep_count = ?`,
		id, enabledVal, req.KeepCount, enabledVal, req.KeepCount); err != nil {
		log.Printf("保存网站备份设置失败 site=%d: %v", id, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("设置保存失败"))
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "设置已保存"}))
}

func (h *BackupHandler) ClearDatabase(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	site := getWebsiteByID(id)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}
	if !executor.TryAcquireSiteOpLock(id, "clear_database") {
		c.JSON(http.StatusConflict, models.ErrorResponse("该网站正在执行其它维护操作，请稍后重试"))
		return
	}
	defer executor.ReleaseSiteOpLock(id)
	if rejectIfAIDevelopmentAccessActive(c, id) {
		return
	}
	if locked, err := executor.SiteMigrationLocked(c.Request.Context(), site.ID, site.Domain); err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("检查网站搬家状态失败"))
		return
	} else if locked {
		c.JSON(http.StatusConflict, models.ErrorResponse("网站正在搬家，不能清空数据库"))
		return
	}

	if site.DBName == "" || len(site.DBName) > 64 || !mysqlIdentifierRe.MatchString(site.DBName) {
		log.Printf("拒绝清空异常数据库名 site=%d db=%q", id, site.DBName)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("数据库名异常，已拒绝执行"))
		return
	}

	dbPass := config.MariaDBRootPassword()
	if dbPass == "" {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("无法读取数据库密码"))
		return
	}

	if err := executor.ClearDatabaseTables(int64(site.ID), site.DBName, dbPass); err != nil {
		log.Printf("清空数据库失败 site=%s: %v", site.DBName, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(err.Error()))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "数据库已清空"}))
}
