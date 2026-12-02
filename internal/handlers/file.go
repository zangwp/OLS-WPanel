package handlers

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/executor"
	"github.com/zangwp/OLS-WPanel/internal/i18n"
	"github.com/zangwp/OLS-WPanel/internal/models"

	"github.com/gin-gonic/gin"
	"golang.org/x/text/encoding/simplifiedchinese"
)

type FileHandler struct{}

const (
	// maxArchiveEntries bounds work completed synchronously in one HTTP request.
	// 300,000 allows roughly three times a typical WooCommerce archive. Larger archives
	// should use SSH extraction through archiveTooHeavyMessage.
	maxArchiveEntries      = 300000
	maxPanelArchiveBytes   = int64(5 * 1024 * 1024 * 1024)
	maxPanelExtractedBytes = int64(20 * 1024 * 1024 * 1024)
	uploadChunkSize        = int64(5 * 1024 * 1024)
	maxUploadChunks        = 20000
	maxUploadFileSize      = maxUploadChunks * uploadChunkSize
	uploadSessionDirPrefix = "olswpanel-upload-"
	uploadSessionTTL       = 24 * time.Hour
)

var uploadSessionLocks [64]sync.Mutex

func uploadSessionLock(dir string) *sync.Mutex {
	sum := sha256.Sum256([]byte(dir))
	return &uploadSessionLocks[int(sum[0])%len(uploadSessionLocks)]
}

type uploadSession struct {
	Filename     string `json:"filename"`
	FileSize     int64  `json:"file_size"`
	TotalChunks  int    `json:"total_chunks"`
	SiteID       int    `json:"site_id"`
	Path         string `json:"path"`
	LastModified int64  `json:"last_modified"`
	CreatedAt    int64  `json:"created_at"`
}

type fileEntry struct {
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"mod_time"`
}

type fileTransferRequest struct {
	SiteID int `json:"site_id"`
	// DestSiteID is optional to keep existing same-site copy/move requests compatible.
	DestSiteID     *int     `json:"dest_site_id"`
	SrcPath        string   `json:"src_path"`
	Names          []string `json:"names"`
	DestPath       string   `json:"dest_path"`
	ConflictPolicy string   `json:"conflict_policy"`
}

type fileTransferItem struct {
	name     string
	src      string
	dest     string
	conflict bool
}

type fileTransferError struct {
	status    int
	message   string
	conflicts []string
}

func (e *fileTransferError) Error() string {
	return e.message
}

func newFileTransferError(status int, format string, args ...interface{}) error {
	return &fileTransferError{status: status, message: fmt.Sprintf(format, args...)}
}

func newFileTransferConflictError(conflicts []string) error {
	return &fileTransferError{
		status:    http.StatusConflict,
		message:   "以下项目已存在，请选择覆盖或跳过",
		conflicts: conflicts,
	}
}

func fileTransferHTTPStatus(err error) int {
	var transferErr *fileTransferError
	if errors.As(err, &transferErr) {
		return transferErr.status
	}
	return http.StatusInternalServerError
}

func fileTransferConflicts(err error) []string {
	var transferErr *fileTransferError
	if errors.As(err, &transferErr) {
		return transferErr.conflicts
	}
	return nil
}

func respondFileTransferError(c *gin.Context, err error) {
	if conflicts := fileTransferConflicts(err); len(conflicts) > 0 {
		c.JSON(fileTransferHTTPStatus(err), gin.H{
			"success":   false,
			"message":   err.Error(),
			"conflicts": conflicts,
		})
		return
	}
	c.JSON(fileTransferHTTPStatus(err), models.ErrorResponse(err.Error()))
}

const (
	fileConflictPolicyError     = "error"
	fileConflictPolicyOverwrite = "overwrite"
	fileConflictPolicySkip      = "skip"
)

func normalizeFileConflictPolicy(policy string) (string, error) {
	switch strings.TrimSpace(policy) {
	case "", fileConflictPolicyError:
		return fileConflictPolicyError, nil
	case fileConflictPolicyOverwrite:
		return fileConflictPolicyOverwrite, nil
	case fileConflictPolicySkip:
		return fileConflictPolicySkip, nil
	default:
		return "", newFileTransferError(http.StatusBadRequest, "冲突处理策略无效")
	}
}

const (
	defaultFilePageSize  = 50
	maxFilePageSize      = 200
	directorySizeTimeout = 60 * time.Second
)

var directorySizeSlots = make(chan struct{}, 2)

func fileBasePath(siteID int) (string, error) {
	if siteID == 0 {
		return dbBackupRoot(), nil
	}
	site := getWebsiteByID(siteID)
	if site == nil {
		return "", fmt.Errorf("网站不存在")
	}
	return site.WebRoot, nil
}

type fileLockWriteError struct {
	message string
}

func (e *fileLockWriteError) Error() string {
	return e.message
}

func newFileLockWriteError() error {
	return &fileLockWriteError{message: "该站点已开启文件锁定，仅允许写入当前锁定模式放行的运行数据目录，且禁止写入 PHP 可执行文件"}
}

func isFileLockWriteError(err error) bool {
	var lockErr *fileLockWriteError
	return errors.As(err, &lockErr)
}

func respondFileWriteError(c *gin.Context, err error) {
	if isFileLockWriteError(err) {
		c.JSON(http.StatusLocked, models.ErrorResponse(err.Error()))
		return
	}
	c.JSON(http.StatusInternalServerError, models.ErrorResponse(err.Error()))
}

func fileLockSite(siteID int) *models.Website {
	if siteID == 0 {
		return nil
	}
	site := getWebsiteByID(siteID)
	if site == nil || site.SiteType != "wordpress" {
		return nil
	}
	return site
}

func checkFileLockWrite(site *models.Website, targetPath string, targetIsDir, allowExecutableCleanup bool) error {
	if site != nil && site.ID > 0 && site.SiteType == "wordpress" && database.GetDB() != nil {
		active, err := database.MaintenanceWindowActive(database.GetDB(), site.ID)
		if err != nil {
			return newFileLockWriteError()
		}
		if active {
			state, err := executor.DefaultMaintenanceManager().Status(site.ID)
			if err != nil || state.State != "unlocked" {
				return newFileLockWriteError()
			}
		}
		// A long copy/extract may outlive a maintenance window. Do not keep
		// authorizing later entries from the pre-relock Website snapshot.
		fresh := *site
		if err := database.GetDB().QueryRow(`SELECT file_lock_enabled,file_lock_mode FROM websites WHERE id=?`, site.ID).Scan(&fresh.FileLockEnabled, &fresh.FileLockMode); err != nil {
			return newFileLockWriteError()
		}
		site = &fresh
	}
	if site == nil || !site.FileLockEnabled || site.SiteType != "wordpress" {
		return nil
	}
	if !isPathWithin(site.WebRoot, targetPath) {
		return newFileLockWriteError()
	}
	resolvedRoot, err := resolvePathForAccess(site.WebRoot)
	if err != nil {
		return newFileLockWriteError()
	}
	resolvedTarget, err := resolvePathForAccess(targetPath)
	if err != nil {
		return newFileLockWriteError()
	}
	mode := executor.EffectiveFileLockMode(site)
	if !executor.IsWPFileLockRuntimeWritablePath(mode, resolvedRoot, resolvedTarget, targetIsDir, allowExecutableCleanup) {
		return newFileLockWriteError()
	}
	return nil
}

func checkSiteFileLockWrite(siteID int, targetPath string, targetIsDir, allowExecutableCleanup bool) error {
	return checkFileLockWrite(fileLockSite(siteID), targetPath, targetIsDir, allowExecutableCleanup)
}

func checkFileMigrationWrite(siteID int) error {
	if siteID == 0 {
		return nil
	}
	site := getWebsiteByID(siteID)
	if site == nil {
		return fmt.Errorf("网站不存在")
	}
	locked, err := executor.SiteMigrationLocked(context.Background(), site.ID, site.Domain)
	if err != nil {
		return fmt.Errorf("无法确认网站搬家状态")
	}
	if locked {
		return fmt.Errorf("网站正在搬家，暂时不能修改文件")
	}
	return nil
}

func saveMultipartFileAtomically(file *multipart.FileHeader, siteID int, basePath, destPath string) error {
	src, err := file.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	return saveFileAtomically(siteID, basePath, destPath, func(dst io.Writer) error {
		_, err := io.Copy(dst, src)
		return err
	})
}

// fileMutationParent holds the destination directory while upload data is read
// and authorization is checked. The canonical parent path also governs locks.
type fileMutationParent struct {
	root      *os.Root
	dir       *os.Root
	requested string
	canonical string
}

var errFileMutationChanged = errors.New("文件或目录已变化，请刷新后重试")

func openFileMutationParent(basePath, targetPath string) (*fileMutationParent, error) {
	requested := filepath.Dir(targetPath)
	canonical, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return nil, err
	}
	root, err := openManagedFileRoot(basePath)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(root.Name(), canonical)
	if err != nil || !filepath.IsLocal(relative) {
		root.Close()
		return nil, fmt.Errorf("路径越权")
	}
	dir, err := root.OpenRoot(relative)
	if err != nil {
		root.Close()
		return nil, err
	}
	return &fileMutationParent{root: root, dir: dir, requested: requested, canonical: canonical}, nil
}

func openManagedFileRoot(basePath string) (*os.Root, error) {
	base, err := filepath.EvalSymlinks(basePath)
	if err != nil {
		return nil, err
	}
	if filepath.Clean(basePath) != base {
		return nil, fmt.Errorf("文件根目录包含符号链接")
	}
	baseInfo, err := os.Lstat(base)
	if err != nil || !baseInfo.IsDir() {
		return nil, fmt.Errorf("文件根目录不可用")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(baseInfo, opened) {
		root.Close()
		return nil, fmt.Errorf("文件根目录已变化")
	}
	return root, nil
}

func resolveManagedFileTarget(basePath, targetPath string) (*os.Root, string, error) {
	root, err := openManagedFileRoot(basePath)
	if err != nil {
		return nil, "", err
	}
	name, err := resolvedFilePathWithin(root, targetPath)
	if err != nil {
		root.Close()
		return nil, "", err
	}
	return root, name, nil
}

func openManagedFileDirectory(basePath, targetPath string) (*os.Root, error) {
	root, name, err := resolveManagedFileTarget(basePath, targetPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.OpenRoot(name)
}

func statManagedFile(basePath, targetPath string) (os.FileInfo, error) {
	root, name, err := resolveManagedFileTarget(basePath, targetPath)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(name)
}

// OpenRoot requires a directory even if the queued name changed during a walk.
func openDirectoryStream(root *os.Root, name string) (*os.File, error) {
	dir, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Open(".")
}

func (parent *fileMutationParent) close() {
	parent.dir.Close()
	parent.root.Close()
}

func (parent *fileMutationParent) checkUnchanged() error {
	opened, err := parent.dir.Stat(".")
	if err != nil {
		return err
	}
	for _, path := range []string{parent.canonical, parent.requested} {
		info, err := os.Stat(path)
		if err != nil || !os.SameFile(opened, info) {
			return errFileMutationChanged
		}
	}
	return nil
}

func (parent *fileMutationParent) checkWrite(siteID int, name string, dir, allowExecutableCleanup bool) error {
	if err := checkSiteFileLockWrite(siteID, filepath.Join(parent.requested, name), dir, allowExecutableCleanup); err != nil {
		return err
	}
	if parent.canonical != parent.requested {
		return checkSiteFileLockWrite(siteID, filepath.Join(parent.canonical, name), dir, allowExecutableCleanup)
	}
	return nil
}

func saveFileAtomically(siteID int, basePath, destPath string, write func(io.Writer) error) error {
	parent, err := openFileMutationParent(basePath, destPath)
	if err != nil {
		return err
	}
	defer parent.close()
	owner, err := managedFileOwner(siteID)
	if err != nil {
		return err
	}
	filename := filepath.Base(destPath)
	return publishManagedFile(parent, filename, owner, 0644, true, write, func() error {
		if err := parent.checkWrite(siteID, filename, false, false); err != nil {
			return err
		}
		return checkFileMigrationWrite(siteID)
	})
}

type fileOwnership func(*os.File) error

func managedFileOwner(siteID int) (fileOwnership, error) {
	if siteID == 0 {
		return nil, nil
	}
	site := getWebsiteByID(siteID)
	if site == nil || site.SystemUser == "" {
		return nil, fmt.Errorf("网站用户不可用")
	}
	return executor.SiteFileOwnership(site.SystemUser)
}

func publishManagedFile(parent *fileMutationParent, name string, owner fileOwnership, mode os.FileMode, replace bool, write func(io.Writer) error, guard func() error) error {
	return executor.PublishRootFile(parent.dir, name, replace, func(file *os.File) error {
		if err := write(file); err != nil {
			return err
		}
		if owner != nil {
			if err := owner(file); err != nil {
				return err
			}
			if parent.canonical == parent.root.Name() && name == "wp-config.php" {
				mode = 0600
			}
		}
		return file.Chmod(mode)
	}, func() error {
		if guard != nil {
			if err := guard(); err != nil {
				return err
			}
		}
		return parent.checkUnchanged()
	})
}

func checkTransferFileLock(srcSiteID, destSiteID int, items []fileTransferItem, move bool) error {
	srcSite := fileLockSite(srcSiteID)
	destSite := fileLockSite(destSiteID)
	for _, item := range items {
		if move {
			info, err := os.Stat(item.src)
			if err != nil {
				return err
			}
			if err := checkFileLockWrite(srcSite, item.src, info.IsDir(), true); err != nil {
				return err
			}
		}
		if err := checkFileLockCopyDestination(destSite, item.src, item.dest); err != nil {
			return err
		}
	}
	return nil
}

func checkFileLockCopyDestination(site *models.Website, src, dest string) error {
	if site == nil || site.SiteType != "wordpress" {
		return nil
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return checkFileLockWrite(site, dest, false, false)
	}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := dest
		if rel != "." {
			target = filepath.Join(dest, rel)
		}
		return checkFileLockWrite(site, target, info.IsDir(), false)
	})
}

func isPathWithin(basePath, targetPath string) bool {
	base, err := filepath.EvalSymlinks(filepath.Clean(basePath))
	if err != nil {
		if runtime.GOOS != "windows" {
			return false
		}
		base, err = filepath.Abs(filepath.Clean(basePath))
		if err != nil {
			return false
		}
	}
	target, err := resolvePathForAccess(targetPath)
	if err != nil {
		return false
	}
	base = filepath.Clean(base)
	target = filepath.Clean(target)
	if runtime.GOOS == "windows" {
		base = strings.ToLower(base)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func isSamePath(basePath, targetPath string) bool {
	base, err := filepath.EvalSymlinks(filepath.Clean(basePath))
	if err != nil {
		if runtime.GOOS != "windows" {
			return false
		}
		base, err = filepath.Abs(filepath.Clean(basePath))
		if err != nil {
			return false
		}
	}
	target, err := resolvePathForAccess(targetPath)
	if err != nil {
		return false
	}
	base = filepath.Clean(base)
	target = filepath.Clean(target)
	if runtime.GOOS == "windows" {
		base = strings.ToLower(base)
		target = strings.ToLower(target)
	}
	return base == target
}

func normalizeFilePage(page, perPage int) (int, int) {
	if page < 1 {
		page = 1
	}
	if perPage <= 0 {
		perPage = defaultFilePageSize
	}
	if perPage > maxFilePageSize {
		perPage = maxFilePageSize
	}
	return page, perPage
}

func sortFileEntries(files []fileEntry, sortBy, sortDir string) {
	if sortDir != "desc" {
		sortDir = "asc"
	}
	switch sortBy {
	case "type", "size", "time":
	default:
		sortBy = "name"
	}
	dir := 1
	if sortDir == "desc" {
		dir = -1
	}
	sort.SliceStable(files, func(i, j int) bool {
		a := files[i]
		b := files[j]
		if a.IsDir != b.IsDir {
			return a.IsDir
		}
		cmp := 0
		switch sortBy {
		case "type":
			cmp = strings.Compare(fileEntryType(a), fileEntryType(b))
		case "size":
			if a.Size < b.Size {
				cmp = -1
			} else if a.Size > b.Size {
				cmp = 1
			}
		case "time":
			cmp = strings.Compare(a.ModTime, b.ModTime)
		default:
			cmp = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		}
		if cmp == 0 {
			cmp = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		}
		return dir*cmp < 0
	})
}

func fileEntryType(f fileEntry) string {
	if f.IsDir {
		return ""
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(f.Name)), ".")
	if ext == "" {
		return f.Name
	}
	return ext
}

func paginateFileEntries(files []fileEntry, page, perPage int) ([]fileEntry, int, int) {
	page, perPage = normalizeFilePage(page, perPage)
	total := len(files)
	totalPages := (total + perPage - 1) / perPage
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	start := (page - 1) * perPage
	end := start + perPage
	if end > total {
		end = total
	}
	if start >= total {
		return []fileEntry{}, page, totalPages
	}
	return files[start:end], page, totalPages
}

func cleanFileOperationName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || filepath.IsAbs(name) || strings.ContainsAny(name, "/\\") {
		return "", fmt.Errorf("文件名非法")
	}
	return name, nil
}

func resolvePathForAccess(path string) (string, error) {
	cleanPath := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleanPath); err == nil {
		return resolved, nil
	}
	// Walk upward to the nearest existing directory.
	for p := filepath.Dir(cleanPath); ; p = filepath.Dir(p) {
		resolved, err := filepath.EvalSymlinks(p)
		if err == nil {
			rel, relErr := filepath.Rel(p, cleanPath)
			if relErr != nil {
				return "", relErr
			}
			return filepath.Join(resolved, rel), nil
		}
		parent := filepath.Dir(p)
		if p == "/" || p == "." || parent == p {
			// An absent root cannot be verified; fall back to the cleaned path.
			return cleanPath, nil
		}
	}
}

func uploadSessionRoot() string {
	if config.AppConfig != nil {
		if config.AppConfig.Panel.DataDir != "" {
			return filepath.Join(config.AppConfig.Panel.DataDir, "upload-sessions")
		}
		if config.AppConfig.Panel.BackupDir != "" {
			return filepath.Join(config.AppConfig.Panel.BackupDir, "upload-sessions")
		}
	}
	return filepath.Join(os.TempDir(), "olswpanel-upload-sessions")
}

func uploadSessionDir(uploadID string) string {
	return filepath.Join(uploadSessionRoot(), uploadSessionDirPrefix+filepath.Base(uploadID))
}

func uploadSessionMetaPath(dir string) string {
	return filepath.Join(dir, "session.json")
}

func cleanupExpiredUploadSessions(root string, ttl time.Duration) {
	if root == "" || ttl <= 0 {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("扫描上传会话目录失败 root=%s: %v", root, err)
		}
		return
	}

	now := time.Now()
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), uploadSessionDirPrefix) {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		lock := uploadSessionLock(dir)
		if !lock.TryLock() {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil {
			lock.Unlock()
			continue
		}
		lastActive := info.ModTime()
		if session, err := loadUploadSession(dir); err == nil && session.CreatedAt > 0 {
			createdAt := time.Unix(session.CreatedAt, 0)
			if createdAt.After(lastActive) {
				lastActive = createdAt
			}
		}
		if now.Sub(lastActive) <= ttl {
			lock.Unlock()
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("清理过期上传会话失败 dir=%s: %v", dir, err)
		}
		lock.Unlock()
	}
}

func cleanupUploadSessions() {
	cleanupExpiredUploadSessions(uploadSessionRoot(), uploadSessionTTL)
	legacyRoot := os.TempDir()
	if legacyRoot != uploadSessionRoot() {
		cleanupExpiredUploadSessions(legacyRoot, uploadSessionTTL)
	}
}

func uploadSaveErrorMessage(action string, err error) string {
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no space left on device") {
		return action + "失败：上传暂存空间不足，请清理磁盘后重试"
	}
	return action + "失败"
}

func sanitizeUploadFilename(filename string) string {
	name := filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
	if name == "." || name == "/" || name == "\\" {
		return ""
	}
	return name
}

func expectedUploadChunks(fileSize int64) int {
	if fileSize <= 0 {
		return 0
	}
	return int((fileSize-1)/uploadChunkSize + 1)
}

func (s uploadSession) validSize() bool {
	return s.FileSize >= 0 && s.FileSize <= maxUploadFileSize && s.TotalChunks == expectedUploadChunks(s.FileSize)
}

func (s uploadSession) chunkSize(index int) int64 {
	return min(uploadChunkSize, s.FileSize-int64(index)*uploadChunkSize)
}

func makeUploadID(s uploadSession) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s\x00%d\x00%d\x00%d",
		s.SiteID, filepath.Clean(s.Path), s.Filename, s.FileSize, s.TotalChunks, s.LastModified,
	)))
	return hex.EncodeToString(sum[:16])
}

func saveUploadSession(dir string, s uploadSession) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return executor.PublishRootFile(root, "session.json", true, func(file *os.File) error {
		_, err := file.Write(data)
		return err
	}, nil)
}

func loadUploadSession(dir string) (uploadSession, error) {
	var s uploadSession
	data, err := os.ReadFile(uploadSessionMetaPath(dir))
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(data, &s)
	return s, err
}

func completedUploadChunks(dir string, session uploadSession) []int {
	completed := make([]int, 0)
	for i := 0; i < session.TotalChunks; i++ {
		if uploadChunkValid(dir, session, i) {
			completed = append(completed, i)
		}
	}
	return completed
}

func missingUploadChunks(dir string, session uploadSession) []int {
	missing := make([]int, 0)
	for i := 0; i < session.TotalChunks; i++ {
		if !uploadChunkValid(dir, session, i) {
			missing = append(missing, i)
		}
	}
	return missing
}

func uploadChunkValid(dir string, session uploadSession, index int) bool {
	info, err := os.Lstat(filepath.Join(dir, fmt.Sprintf("chunk-%d", index)))
	return err == nil && info.Mode().IsRegular() && info.Size() == session.chunkSize(index)
}

func (h *FileHandler) List(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.DefaultQuery("path", "/")
	hasPagingParams := c.Query("page") != "" || c.Query("per_page") != "" || c.Query("sort_by") != "" || c.Query("sort_dir") != ""
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", strconv.Itoa(defaultFilePageSize)))
	page, perPage = normalizeFilePage(page, perPage)
	sortBy := c.DefaultQuery("sort_by", "name")
	sortDir := c.DefaultQuery("sort_dir", "asc")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}

	root, err := openManagedFileDirectory(basePath, fullPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("读取目录失败"))
		return
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		log.Printf("读取目录失败 path=%s: %v", fullPath, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("读取目录失败"))
		return
	}
	defer dir.Close()
	ctx, cancel := context.WithTimeout(c.Request.Context(), fileListTimeout)
	defer cancel()
	listing, err := readFileList(ctx, dir, fileListOptions{page: page, perPage: perPage, sortBy: sortBy, sortDir: sortDir, paged: hasPagingParams})
	if err != nil {
		switch {
		case errors.Is(err, errFileListTooLarge):
			c.JSON(http.StatusUnprocessableEntity, models.ErrorResponse(i18n.TE(c.Request, "files.directory_list_too_large")))
		case errors.Is(err, errFileListChanged):
			c.JSON(http.StatusConflict, models.ErrorResponse(i18n.TE(c.Request, "files.directory_list_changed")))
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			c.JSON(http.StatusServiceUnavailable, models.ErrorResponse(i18n.TE(c.Request, "files.directory_list_timeout")))
		default:
			log.Printf("读取目录失败 path=%s: %v", fullPath, err)
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("读取目录失败"))
		}
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"path":        relPath,
		"files":       listing.files,
		"total":       listing.total,
		"page":        listing.page,
		"per_page":    listing.perPage,
		"total_pages": listing.totalPages,
	}))
}

func (h *FileHandler) DirectorySize(c *gin.Context) {
	siteID, err := strconv.Atoi(c.Query("site_id"))
	if err != nil || siteID < 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_invalid_site")))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse(i18n.TE(c.Request, "website.not_found")))
		return
	}
	targetPath := filepath.Clean(filepath.Join(basePath, c.DefaultQuery("path", "/")))
	if !isPathWithin(basePath, targetPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse(i18n.TE(c.Request, "files.path_out_of_bounds")))
		return
	}
	containsSymlink, err := pathContainsSymlinkBelowRoot(basePath, targetPath)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_not_found")))
		return
	}
	if containsSymlink {
		c.JSON(http.StatusForbidden, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_symlink")))
		return
	}
	root, err := openManagedFileDirectory(basePath, targetPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_not_directory")))
		return
	}
	defer root.Close()

	select {
	case directorySizeSlots <- struct{}{}:
		defer func() { <-directorySizeSlots }()
	default:
		c.JSON(http.StatusTooManyRequests, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_busy")))
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), directorySizeTimeout)
	defer cancel()
	size, err := calculateDirectorySize(ctx, root)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_timeout")))
			return
		}
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(i18n.TE(c.Request, "files.directory_size_failed")))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"size":          size,
		"calculated_at": time.Now().Format(time.RFC3339),
	}))
}

func pathContainsSymlinkBelowRoot(basePath, targetPath string) (bool, error) {
	rel, err := filepath.Rel(filepath.Clean(basePath), filepath.Clean(targetPath))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, errors.New("path outside root")
	}
	if rel == "." {
		return false, nil
	}
	current := filepath.Clean(basePath)
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return false, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true, nil
		}
	}
	return false, nil
}

func calculateDirectorySize(ctx context.Context, root *os.Root) (int64, error) {
	var total int64
	directories := []string{"."}
	for len(directories) > 0 {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		default:
		}

		dirPath := directories[len(directories)-1]
		directories = directories[:len(directories)-1]
		dir, err := openDirectoryStream(root, dirPath)
		if err != nil {
			return 0, err
		}
		for {
			entries, readErr := dir.ReadDir(256)
			for _, entry := range entries {
				select {
				case <-ctx.Done():
					_ = dir.Close()
					return 0, ctx.Err()
				default:
				}
				if entry.Type()&os.ModeSymlink != 0 {
					continue
				}
				entryPath := filepath.Join(dirPath, entry.Name())
				if entry.IsDir() {
					directories = append(directories, entryPath)
					continue
				}
				info, err := entry.Info()
				if err != nil {
					_ = dir.Close()
					return 0, err
				}
				if info.Size() > 0 && total > int64(^uint64(0)>>1)-info.Size() {
					_ = dir.Close()
					return 0, errors.New("directory size overflow")
				}
				total += info.Size()
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				_ = dir.Close()
				return 0, readErr
			}
		}
		if err := dir.Close(); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (h *FileHandler) Upload(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.DefaultQuery("path", "/")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请选择文件"))
		return
	}

	destPath := filepath.Join(basePath, relPath, filepath.Base(file.Filename))
	destPath = filepath.Clean(destPath)
	if !isPathWithin(basePath, destPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: siteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkSiteFileLockWrite(siteID, destPath, false, false); err != nil {
		respondFileWriteError(c, err)
		return
	}
	if err := checkFileMigrationWrite(siteID); err != nil {
		c.JSON(http.StatusConflict, models.ErrorResponse(err.Error()))
		return
	}

	if err := saveMultipartFileAtomically(file, siteID, basePath, destPath); err != nil {
		log.Printf("文件上传失败 path=%s: %v", destPath, err)
		respondFileWriteError(c, fmt.Errorf("上传失败: %w", err))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "文件上传成功"}))
}

func (h *FileHandler) UploadInit(c *gin.Context) {
	var req struct {
		Filename     string `json:"filename"`
		FileSize     int64  `json:"file_size"`
		TotalChunks  int    `json:"total_chunks"`
		SiteID       *int   `json:"site_id"`
		Path         string `json:"path"`
		LastModified int64  `json:"last_modified"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数无效"))
		return
	}
	if req.SiteID == nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请选择网站或备份目录"))
		return
	}
	siteID := *req.SiteID
	filename := sanitizeUploadFilename(req.Filename)
	if filename == "" || req.FileSize < 0 || req.FileSize > maxUploadFileSize || req.TotalChunks != expectedUploadChunks(req.FileSize) {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数无效"))
		return
	}
	if req.Path == "" {
		req.Path = "/"
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}
	destPath := filepath.Join(basePath, req.Path, filename)
	destPath = filepath.Clean(destPath)
	if !isPathWithin(basePath, destPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	if err := checkSiteFileLockWrite(siteID, destPath, false, false); err != nil {
		respondFileWriteError(c, err)
		return
	}
	if err := checkFileMigrationWrite(siteID); err != nil {
		c.JSON(http.StatusConflict, models.ErrorResponse(err.Error()))
		return
	}

	cleanupUploadSessions()

	session := uploadSession{
		Filename:     filename,
		FileSize:     req.FileSize,
		TotalChunks:  req.TotalChunks,
		SiteID:       siteID,
		Path:         req.Path,
		LastModified: req.LastModified,
		CreatedAt:    time.Now().Unix(),
	}
	uploadID := makeUploadID(session)
	dir := uploadSessionDir(uploadID)
	lock := uploadSessionLock(dir)
	lock.Lock()
	defer lock.Unlock()
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Printf("创建上传会话失败 dir=%s: %v", dir, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(uploadSaveErrorMessage("创建上传会话", err)))
		return
	}
	if existing, err := loadUploadSession(dir); err == nil {
		session.CreatedAt = existing.CreatedAt
	}
	if err := saveUploadSession(dir, session); err != nil {
		log.Printf("保存上传会话失败 dir=%s: %v", dir, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(uploadSaveErrorMessage("保存上传会话", err)))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"upload_id":        uploadID,
		"completed_chunks": completedUploadChunks(dir, session),
	}))
}

func (h *FileHandler) UploadChunk(c *gin.Context) {
	uploadID := c.PostForm("upload_id")
	chunkIdxStr := c.PostForm("chunk_index")
	if uploadID == "" || chunkIdxStr == "" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数无效"))
		return
	}

	chunkIdx, err := strconv.Atoi(chunkIdxStr)
	if err != nil || chunkIdx < 0 || chunkIdx >= maxUploadChunks {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("分片索引无效"))
		return
	}

	dir := uploadSessionDir(uploadID)
	lock := uploadSessionLock(dir)
	lock.Lock()
	defer lock.Unlock()
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		c.JSON(http.StatusNotFound, models.ErrorResponse("上传会话不存在"))
		return
	}
	session, err := loadUploadSession(dir)
	if err != nil || !session.validSize() {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("上传会话无效"))
		return
	}
	if chunkIdx >= session.TotalChunks {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("分片索引无效"))
		return
	}

	file, err := c.FormFile("chunk")
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请选择文件"))
		return
	}
	expectedSize := session.chunkSize(chunkIdx)
	if file.Size != expectedSize {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("分片大小无效"))
		return
	}

	chunkName := fmt.Sprintf("chunk-%d", chunkIdx)
	if err := publishUploadChunk(dir, chunkName, file, expectedSize); err != nil {
		log.Printf("保存上传分片失败 dir=%s chunk=%s: %v", dir, chunkName, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(uploadSaveErrorMessage("保存分片", err)))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"chunk_index": chunkIdx}))
}

func publishUploadChunk(dir, name string, file *multipart.FileHeader, expectedSize int64) error {
	src, err := file.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return executor.PublishRootFile(root, name, true, func(dst *os.File) error {
		size, err := io.Copy(dst, io.LimitReader(src, expectedSize+1))
		if err != nil {
			return err
		}
		if size != expectedSize {
			return fmt.Errorf("uploaded chunk size changed")
		}
		return nil
	}, nil)
}

func (h *FileHandler) UploadComplete(c *gin.Context) {
	var req struct {
		UploadID string `json:"upload_id"`
		SiteID   *int   `json:"site_id"`
		Path     string `json:"path"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.UploadID == "" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数无效"))
		return
	}
	if req.SiteID == nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请选择网站或备份目录"))
		return
	}

	uploadID := filepath.Base(req.UploadID)
	dir := uploadSessionDir(uploadID)
	lock := uploadSessionLock(dir)
	lock.Lock()
	defer lock.Unlock()
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		c.JSON(http.StatusNotFound, models.ErrorResponse("上传会话不存在"))
		return
	}
	session, err := loadUploadSession(dir)
	if err != nil || !session.validSize() {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("上传会话无效"))
		return
	}
	if *req.SiteID != session.SiteID || filepath.Clean(req.Path) != filepath.Clean(session.Path) {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("上传会话不匹配"))
		return
	}

	basePath, err := fileBasePath(session.SiteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	destPath := filepath.Join(basePath, session.Path, session.Filename)
	destPath = filepath.Clean(destPath)
	if !isPathWithin(basePath, destPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: session.SiteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkSiteFileLockWrite(session.SiteID, destPath, false, false); err != nil {
		respondFileWriteError(c, err)
		return
	}
	if err := checkFileMigrationWrite(session.SiteID); err != nil {
		c.JSON(http.StatusConflict, models.ErrorResponse(err.Error()))
		return
	}

	if missing := missingUploadChunks(dir, session); len(missing) > 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(fmt.Sprintf("分片 %d 缺失，请重新上传", missing[0])))
		return
	}

	err = saveFileAtomically(session.SiteID, basePath, destPath, func(dst io.Writer) error {
		return mergeUploadChunks(dir, session, dst)
	})
	if err != nil {
		if isFileLockWriteError(err) {
			respondFileWriteError(c, err)
			return
		}
		log.Printf("合并上传分片失败 dest=%s: %v", destPath, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse(uploadSaveErrorMessage("保存文件", err)))
		return
	}
	os.RemoveAll(dir)
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "上传完成"}))
}

func mergeUploadChunks(dir string, session uploadSession, dst io.Writer) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var total int64
	for index := 0; index < session.TotalChunks; index++ {
		name := fmt.Sprintf("chunk-%d", index)
		expected := session.chunkSize(index)
		src, err := openRootRegularFile(root, name)
		if err != nil {
			return fmt.Errorf("读取分片 %d 失败: %w", index, err)
		}
		n, copyErr := io.Copy(dst, io.LimitReader(src, expected+1))
		if err := errors.Join(copyErr, src.Close()); err != nil {
			return fmt.Errorf("合并分片 %d 失败: %w", index, err)
		}
		if n != expected {
			return fmt.Errorf("分片 %d 大小不符，请重新上传", index)
		}
		total += n
	}
	if total != session.FileSize {
		return fmt.Errorf("上传文件大小不符，请重新上传")
	}
	return nil
}

func openRootRegularFile(root *os.Root, name string) (*os.File, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	return openCheckedRegularFile(root, name, info)
}

func openCheckedRegularFile(root *os.Root, name string, info os.FileInfo) (*os.File, error) {
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("不是普通文件")
	}
	file, err := root.OpenFile(name, regularFileReadFlags, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		file.Close()
		return nil, errFileMutationChanged
	}
	return file, nil
}

func (h *FileHandler) Download(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.Query("path")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	root, err := openManagedFileRoot(basePath)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("文件不存在"))
		return
	}
	defer root.Close()
	name, err := filepath.Rel(basePath, fullPath)
	if err != nil || !filepath.IsLocal(name) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	file, err := openRootRegularFile(root, name)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("文件不存在"))
		return
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("文件不存在"))
		return
	}
	filename := filepath.Base(name)
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	http.ServeContent(c.Writer, c.Request, filename, opened.ModTime(), file)
}

func (h *FileHandler) Delete(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.Query("path")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	if isSamePath(basePath, fullPath) {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("不能删除根目录"))
		return
	}
	root, err := openManagedFileRoot(basePath)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("路径不存在"))
		return
	}
	defer root.Close()
	name, err := filepath.Rel(basePath, fullPath)
	if err != nil || !filepath.IsLocal(name) || name == "." {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	info, err := root.Stat(name)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("路径不存在"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: siteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkSiteFileLockWrite(siteID, fullPath, info.IsDir(), true); err != nil {
		respondFileWriteError(c, err)
		return
	}

	if info.IsDir() {
		if err := root.RemoveAll(name); err != nil {
			log.Printf("删除失败 path=%s: %v", fullPath, err)
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("删除失败"))
			return
		}
	} else {
		if err := root.Remove(name); err != nil {
			log.Printf("删除失败 path=%s: %v", fullPath, err)
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("删除失败"))
			return
		}
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "删除成功"}))
}

func (h *FileHandler) Rename(c *gin.Context) {
	var req struct {
		SiteID  int    `json:"site_id"`
		OldPath string `json:"old_path"`
		NewName string `json:"new_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数错误"))
		return
	}

	basePath, err := fileBasePath(req.SiteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	if req.NewName == "" || req.NewName == "." || req.NewName == ".." || filepath.Base(req.NewName) != req.NewName || strings.ContainsAny(req.NewName, `/\\`) {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("新名称不能包含路径"))
		return
	}

	oldFull := filepath.Clean(filepath.Join(basePath, req.OldPath))
	newFull := filepath.Join(filepath.Dir(oldFull), req.NewName)

	if !isPathWithin(basePath, oldFull) ||
		!isPathWithin(basePath, newFull) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	if isSamePath(oldFull, newFull) {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("新名称与原名称相同"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: req.SiteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	err = renameSitePath(req.SiteID, basePath, oldFull, newFull, false)
	switch {
	case errors.Is(err, os.ErrNotExist):
		c.JSON(http.StatusNotFound, models.ErrorResponse("路径不存在"))
	case isFileLockWriteError(err):
		respondFileWriteError(c, err)
	case errors.Is(err, errFileMutationChanged):
		c.JSON(http.StatusConflict, models.ErrorResponse(err.Error()))
	case errors.Is(err, os.ErrExist):
		c.JSON(http.StatusConflict, models.ErrorResponse("同名文件或目录已存在"))
	case err != nil:
		log.Printf("重命名失败 old=%s new=%s: %v", oldFull, newFull, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("重命名失败"))
	default:
		c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "重命名成功"}))
	}
}

func (h *FileHandler) Permissions(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.Query("path")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}

	info, err := statManagedFile(basePath, fullPath)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("路径不存在"))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"path":        relPath,
		"permissions": info.Mode().String(),
		"size":        info.Size(),
		"mod_time":    info.ModTime().Format("2006-01-02 15:04:05"),
		"is_dir":      info.IsDir(),
	}))
}

func (h *FileHandler) BatchCompress(c *gin.Context) {
	var req struct {
		SiteID      int      `json:"site_id"`
		Path        string   `json:"path"`
		Names       []string `json:"names"`
		ArchiveName string   `json:"archive_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Names) == 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请选择要压缩的文件或目录"))
		return
	}

	basePath, err := fileBasePath(req.SiteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	workPath := filepath.Join(basePath, req.Path)
	workPath = filepath.Clean(workPath)
	if !isPathWithin(basePath, workPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}

	archiveName := strings.TrimSpace(req.ArchiveName)
	if archiveName == "" {
		archiveName = fmt.Sprintf("archive_%s.zip", time.Now().Format("20060102_150405"))
	}
	if !strings.HasSuffix(strings.ToLower(archiveName), ".zip") {
		archiveName += ".zip"
	}

	zipPath := filepath.Join(workPath, archiveName)
	if !isPathWithin(basePath, zipPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("压缩文件名非法"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: req.SiteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkSiteFileLockWrite(req.SiteID, zipPath, false, false); err != nil {
		respondFileWriteError(c, err)
		return
	}
	sources := make([]string, 0, len(req.Names))
	for _, name := range req.Names {
		cleanName, cleanErr := cleanFileOperationName(name)
		if cleanErr != nil {
			c.JSON(http.StatusBadRequest, models.ErrorResponse(cleanErr.Error()))
			return
		}
		fullPath := filepath.Join(workPath, cleanName)
		if !isPathWithin(basePath, fullPath) {
			c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
			return
		}
		sources = append(sources, fullPath)
	}
	if err := writeZIPArchive(c.Request.Context(), req.SiteID, zipPath, basePath, basePath, sources); err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("压缩失败: "+err.Error()))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": fmt.Sprintf("已压缩为 %s", archiveName)}))
}

func (h *FileHandler) Compress(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.Query("path")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}

	if _, err := statManagedFile(basePath, fullPath); err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("路径不存在"))
		return
	}

	zipName := filepath.Base(fullPath) + ".zip"
	zipPath := filepath.Join(filepath.Dir(fullPath), zipName)
	if !isPathWithin(basePath, zipPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("压缩文件名非法"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: siteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkSiteFileLockWrite(siteID, zipPath, false, false); err != nil {
		respondFileWriteError(c, err)
		return
	}
	baseDir := filepath.Dir(fullPath)
	if err := writeZIPArchive(c.Request.Context(), siteID, zipPath, basePath, baseDir, []string{fullPath}); err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("压缩失败: "+err.Error()))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": fmt.Sprintf("已压缩为 %s", zipName)}))
}

func writeZIPArchive(ctx context.Context, siteID int, targetPath, managedRoot, nameRoot string, sources []string) error {
	root, err := openManagedFileRoot(managedRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	target, err := resolvedFilePathWithin(root, targetPath)
	if err != nil {
		return err
	}
	return saveFileAtomically(siteID, managedRoot, targetPath, func(out io.Writer) error {
		w := zip.NewWriter(out)
		count := 0
		var total int64
		for _, source := range sources {
			sourceName, err := filepath.Rel(managedRoot, source)
			if err != nil || !filepath.IsLocal(sourceName) {
				return fmt.Errorf("invalid archive source")
			}
			canonical, err := resolvedFilePathWithin(root, source)
			if err != nil {
				return err
			}
			if overlap, err := filepath.Rel(canonical, target); err == nil && filepath.IsLocal(overlap) {
				return fmt.Errorf("archive destination must be outside the sources")
			}
			err = fs.WalkDir(root.FS(), filepath.ToSlash(sourceName), func(name string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if !info.IsDir() && !info.Mode().IsRegular() {
					return fmt.Errorf("unsupported archive entry: %s", name)
				}
				count++
				if count > maxArchiveEntries {
					return fmt.Errorf("文件数量超过在线压缩上限 %d", maxArchiveEntries)
				}
				if !info.IsDir() {
					if info.Size() < 0 || total > maxPanelArchiveBytes-info.Size() {
						return fmt.Errorf("源文件总大小超过在线压缩上限 %s", formatFileSize(maxPanelArchiveBytes))
					}
					total += info.Size()
				}
				archiveName, err := filepath.Rel(nameRoot, filepath.Join(managedRoot, filepath.FromSlash(name)))
				if err != nil || !filepath.IsLocal(archiveName) {
					return fmt.Errorf("invalid archive entry")
				}
				header, err := zip.FileInfoHeader(info)
				if err != nil {
					return err
				}
				header.Name = filepath.ToSlash(archiveName)
				header.Method = zip.Deflate
				if info.IsDir() {
					header.Name += "/"
				}
				writer, err := w.CreateHeader(header)
				if err != nil || info.IsDir() {
					return err
				}
				src, err := openRootRegularFile(root, filepath.FromSlash(name))
				if err != nil {
					return err
				}
				defer src.Close()
				opened, err := src.Stat()
				if err != nil || !sameTransferEntry(info, opened) {
					return errFileMutationChanged
				}
				n, err := io.Copy(writer, io.LimitReader(src, info.Size()+1))
				if err != nil {
					return err
				}
				after, err := src.Stat()
				if err != nil || n != info.Size() || !sameTransferEntry(opened, after) {
					return errFileMutationChanged
				}
				return ctx.Err()
			})
			if err != nil {
				return err
			}
		}
		return w.Close()
	})
}

func archiveFormat(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return "zip"
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return "tar.gz"
	case strings.HasSuffix(lower, ".tar.bz2"), strings.HasSuffix(lower, ".tbz2"):
		return "tar.bz2"
	case strings.HasSuffix(lower, ".tar"):
		return "tar"
	default:
		return ""
	}
}

func supportedArchiveMessage() string {
	return "仅支持解压 .zip / .tar / .tar.gz / .tgz / .tar.bz2 / .tbz2 文件"
}

func shellQuoteForDisplay(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func archiveSSHExtractCommand(archivePath, format string) string {
	dir := filepath.ToSlash(filepath.Dir(archivePath))
	name := filepath.ToSlash(filepath.Base(archivePath))
	switch format {
	case "zip":
		return fmt.Sprintf("cd %s && unzip -o %s", shellQuoteForDisplay(dir), shellQuoteForDisplay(name))
	case "tar":
		return fmt.Sprintf("cd %s && tar xvf %s", shellQuoteForDisplay(dir), shellQuoteForDisplay(name))
	case "tar.gz":
		return fmt.Sprintf("cd %s && tar zxvf %s", shellQuoteForDisplay(dir), shellQuoteForDisplay(name))
	case "tar.bz2":
		return fmt.Sprintf("cd %s && tar jxvf %s", shellQuoteForDisplay(dir), shellQuoteForDisplay(name))
	default:
		return ""
	}
}

// archiveTooHeavyMessage directs archives exceeding size or entry limits to SSH.
// Online extraction runs synchronously; disconnects or restarts can leave partial
// output without rollback. SSH allows background execution and progress monitoring.
func archiveTooHeavyMessage(archivePath, format, reason string) string {
	base := fmt.Sprintf(
		"压缩包%s，面板在线解压是在一次网页请求里同步完成的，没有后台任务和进度显示，"+
			"处理时间过长容易在浏览器关闭、网络波动时中途失败、把文件解压到一半，"+
			"因此面板不支持这类压缩包在线解压。建议改用 SSH 手动解压。",
		reason,
	)
	cmd := archiveSSHExtractCommand(archivePath, format)
	if cmd == "" {
		return base
	}
	return base + "\n" + cmd
}

func oversizedArchiveMessage(archivePath, format string, size int64) string {
	reason := fmt.Sprintf(
		"体积过大（%s，超过面板在线解压上限 %s）",
		formatFileSize(size), formatFileSize(maxPanelArchiveBytes),
	)
	return archiveTooHeavyMessage(archivePath, format, reason)
}

func tooManyEntriesArchiveMessage(archivePath, format string, count int) string {
	reason := fmt.Sprintf(
		"文件数量过多（%d 个，超过面板在线解压上限 %d 个）",
		count, maxArchiveEntries,
	)
	return archiveTooHeavyMessage(archivePath, format, reason)
}

func validateExpandedArchiveSize(destDir string, total int64) error {
	if total < 0 || total > maxPanelExtractedBytes {
		return fmt.Errorf("解压后文件总大小超过面板在线解压上限 %s", formatFileSize(maxPanelExtractedBytes))
	}
	if free, ok := diskAvailableBytes(destDir); ok && free < total+minRemoteImportFreeSpace {
		return fmt.Errorf("目标磁盘空间不足，解压后至少需保留 %s 可用空间", formatFileSize(minRemoteImportFreeSpace))
	}
	return nil
}

func tarExpandedSize(src io.Reader, archivePath, format string) (int64, error) {
	tr, closer, err := openTarReader(src, format)
	if err != nil {
		return 0, err
	}
	defer closer.Close()
	var total int64
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return 0, err
		}
		count++
		if count > maxArchiveEntries {
			return 0, fmt.Errorf("%s", tooManyEntriesArchiveMessage(archivePath, format, count))
		}
		if hdr.Size < 0 || total > maxPanelExtractedBytes-hdr.Size {
			return 0, fmt.Errorf("解压后文件总大小超过面板在线解压上限 %s", formatFileSize(maxPanelExtractedBytes))
		}
		total += hdr.Size
	}
}

func extractFileAtomically(basePath, target string, owner fileOwnership, overwrite bool, lockSite *models.Website, src io.Reader) error {
	parent, err := openFileMutationParent(basePath, target)
	if err != nil {
		return err
	}
	defer parent.close()
	name := filepath.Base(target)
	return publishManagedFile(parent, name, owner, 0644, overwrite, func(dst io.Writer) error {
		_, err := io.Copy(dst, src)
		return err
	}, func() error {
		return checkFileLockWrite(lockSite, filepath.Join(parent.canonical, name), false, false)
	})
}

func mkdirManagedPath(basePath, target string, mode os.FileMode, owner fileOwnership) error {
	root, err := openManagedFileRoot(basePath)
	if err != nil {
		return err
	}
	defer root.Close()
	name, err := resolvedFilePathWithin(root, target)
	if err != nil {
		return err
	}
	if name == "." {
		return nil
	}
	parent := root
	defer func() {
		if parent != root {
			parent.Close()
		}
	}()
	for _, component := range strings.Split(name, string(filepath.Separator)) {
		child, err := executor.EnsureRootDirectory(parent, component, mode, owner)
		if err != nil {
			return err
		}
		if parent != root {
			parent.Close()
		}
		parent = child
	}
	return nil
}

func resolvedFilePathWithin(root *os.Root, target string) (string, error) {
	canonical, err := resolvePathForAccess(target)
	if err != nil {
		return "", err
	}
	name, err := filepath.Rel(root.Name(), canonical)
	if err != nil || !filepath.IsLocal(name) {
		return "", fmt.Errorf("路径越权")
	}
	return name, nil
}

func extractionFailure(err error, completed int) error {
	if completed == 0 {
		return err
	}
	return fmt.Errorf("解压在完成 %d 个条目后失败，目标目录可能已有部分变化: %w", completed, err)
}

func openTarReader(src io.Reader, format string) (*tar.Reader, io.Closer, error) {
	switch format {
	case "tar":
		return tar.NewReader(src), io.NopCloser(src), nil
	case "tar.gz":
		gz, err := gzip.NewReader(src)
		if err != nil {
			return nil, nil, err
		}
		return tar.NewReader(gz), gz, nil
	case "tar.bz2":
		return tar.NewReader(bzip2.NewReader(src)), io.NopCloser(src), nil
	default:
		return nil, nil, fmt.Errorf("unsupported archive format")
	}
}

func tarTargetForHeader(basePath, destDir string, hdr *tar.Header) (string, bool, error) {
	switch hdr.Typeflag {
	case tar.TypeDir, tar.TypeReg, tar.TypeRegA:
	case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
		return "", true, nil
	default:
		return "", false, fmt.Errorf("压缩包包含不支持的条目: %s", hdr.Name)
	}

	if hdr.Name == "" {
		return "", true, nil
	}

	target := filepath.Join(destDir, filepath.FromSlash(hdr.Name))
	target = filepath.Clean(target)
	if !isPathWithin(basePath, target) {
		return "", false, fmt.Errorf("压缩包包含非法路径: %s", hdr.Name)
	}
	return target, false, nil
}

func checkTarArchive(src io.Reader, archivePath, format, basePath, destDir string, overwrite bool, lockSite *models.Website) ([]string, error) {
	tr, closer, err := openTarReader(src, format)
	if err != nil {
		return nil, err
	}
	defer closer.Close()

	var conflicts []string
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		count++
		if count > maxArchiveEntries {
			return nil, fmt.Errorf("%s", tooManyEntriesArchiveMessage(archivePath, format, count))
		}

		target, skip, err := tarTargetForHeader(basePath, destDir, hdr)
		if err != nil {
			return nil, err
		}
		if skip {
			continue
		}
		if err := checkFileLockWrite(lockSite, target, hdr.Typeflag == tar.TypeDir, false); err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeDir || overwrite {
			continue
		}
		if _, err := os.Stat(target); err == nil {
			conflicts = append(conflicts, hdr.Name)
		}
	}
	return conflicts, nil
}

func extractTarArchive(src io.Reader, archivePath, format, basePath, destDir string, owner fileOwnership, overwrite bool, lockSite *models.Website) error {
	tr, closer, err := openTarReader(src, format)
	if err != nil {
		return err
	}
	defer closer.Close()

	count := 0
	completed := 0
	var extractedSize int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return extractionFailure(err, completed)
		}
		count++
		if count > maxArchiveEntries {
			return fmt.Errorf("%s", tooManyEntriesArchiveMessage(archivePath, format, count))
		}

		target, skip, err := tarTargetForHeader(basePath, destDir, hdr)
		if err != nil {
			return extractionFailure(err, completed)
		}
		if skip {
			continue
		}
		if err := checkFileLockWrite(lockSite, target, hdr.Typeflag == tar.TypeDir, false); err != nil {
			return extractionFailure(err, completed)
		}

		if hdr.Typeflag == tar.TypeDir {
			if err := mkdirManagedPath(basePath, target, 0755, owner); err != nil {
				return extractionFailure(fmt.Errorf("创建目录失败: %s", hdr.Name), completed)
			}
			completed++
			continue
		}

		if hdr.Size < 0 || hdr.Size > maxPanelExtractedBytes-extractedSize {
			return extractionFailure(fmt.Errorf("解压后文件总大小超过面板在线解压上限 %s", formatFileSize(maxPanelExtractedBytes)), completed)
		}
		extractedSize += hdr.Size
		if err := mkdirManagedPath(basePath, filepath.Dir(target), 0755, owner); err != nil {
			return extractionFailure(fmt.Errorf("创建目录失败: %s", hdr.Name), completed)
		}
		if err := extractFileAtomically(basePath, target, owner, overwrite, lockSite, tr); err != nil {
			return extractionFailure(fmt.Errorf("写入文件失败 %s: %w", hdr.Name, err), completed)
		}
		completed++
	}
	return nil
}

func decodeZipEntryName(name string) (string, error) {
	if name == "" || utf8.ValidString(name) {
		return name, nil
	}
	decoded, err := simplifiedchinese.GB18030.NewDecoder().String(name)
	if err != nil || !utf8.ValidString(decoded) {
		return "", fmt.Errorf("压缩包包含无法识别编码的文件名")
	}
	return decoded, nil
}

func zipTargetForFile(basePath, destDir string, f *zip.File) (string, string, bool, error) {
	name, err := decodeZipEntryName(f.Name)
	if err != nil {
		return "", "", false, err
	}
	if name == "" {
		return "", "", true, nil
	}
	info := f.FileInfo()
	if !info.IsDir() && info.Mode().Type() != 0 {
		return "", "", false, fmt.Errorf("压缩包包含不支持的条目: %s", name)
	}
	target := filepath.Join(destDir, filepath.FromSlash(name))
	target = filepath.Clean(target)
	if !isPathWithin(basePath, target) {
		return "", "", false, fmt.Errorf("压缩包包含非法路径: %s", name)
	}
	return target, name, false, nil
}

func (h *FileHandler) Decompress(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.Query("path")

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}

	format := archiveFormat(fullPath)
	if format == "" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(supportedArchiveMessage()))
		return
	}

	root, err := openManagedFileRoot(basePath)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("压缩文件不存在"))
		return
	}
	defer root.Close()
	archiveName, err := resolvedFilePathWithin(root, fullPath)
	if err != nil {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	archive, err := openRootRegularFile(root, archiveName)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("压缩文件不存在"))
		return
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("压缩文件不存在"))
		return
	}
	if info.Size() > maxPanelArchiveBytes {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(oversizedArchiveMessage(fullPath, format, info.Size())))
		return
	}

	destDir := filepath.Dir(fullPath)
	overwrite := c.Query("overwrite") == "1"
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: siteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	lockSite := fileLockSite(siteID)
	owner, err := managedFileOwner(siteID)
	if err != nil {
		respondFileWriteError(c, err)
		return
	}
	if siteID != 0 {
		if err := checkFileMigrationWrite(siteID); err != nil {
			c.JSON(http.StatusConflict, models.ErrorResponse(err.Error()))
			return
		}
	}

	if format != "zip" {
		archiveReader := func() *io.SectionReader {
			return io.NewSectionReader(archive, 0, info.Size())
		}
		total, err := tarExpandedSize(archiveReader(), fullPath, format)
		if err != nil {
			c.JSON(http.StatusBadRequest, models.ErrorResponse(err.Error()))
			return
		}
		if err := validateExpandedArchiveSize(destDir, total); err != nil {
			c.JSON(http.StatusBadRequest, models.ErrorResponse(err.Error()))
			return
		}
		conflicts, err := checkTarArchive(archiveReader(), fullPath, format, basePath, destDir, overwrite, lockSite)
		if err != nil {
			if isFileLockWriteError(err) {
				c.JSON(http.StatusLocked, models.ErrorResponse(err.Error()))
			} else {
				c.JSON(http.StatusBadRequest, models.ErrorResponse(err.Error()))
			}
			return
		}
		if len(conflicts) > 0 {
			c.JSON(http.StatusConflict, gin.H{"success": false, "message": "以下文件已存在，确认覆盖？", "conflicts": conflicts})
			return
		}
		if err := extractTarArchive(archiveReader(), fullPath, format, basePath, destDir, owner, overwrite, lockSite); err != nil {
			respondFileWriteError(c, err)
			return
		}
		c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "解压完成"}))
		return
	}

	r, err := zip.NewReader(archive, info.Size())
	if err != nil {
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("打开压缩文件失败"))
		return
	}
	var conflicts []string
	if len(r.File) > maxArchiveEntries {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(tooManyEntriesArchiveMessage(fullPath, format, len(r.File))))
		return
	}
	var expandedSize int64
	for _, f := range r.File {
		entrySize := int64(f.UncompressedSize64)
		if f.UncompressedSize64 > uint64(maxPanelExtractedBytes) || expandedSize > maxPanelExtractedBytes-entrySize {
			c.JSON(http.StatusBadRequest, models.ErrorResponse("解压后文件总大小超过面板在线解压上限 "+formatFileSize(maxPanelExtractedBytes)))
			return
		}
		expandedSize += entrySize
		target, name, skip, err := zipTargetForFile(basePath, destDir, f)
		if err != nil {
			c.JSON(http.StatusForbidden, models.ErrorResponse(err.Error()))
			return
		}
		if skip {
			continue
		}
		if err := checkFileLockWrite(lockSite, target, f.FileInfo().IsDir(), false); err != nil {
			c.JSON(http.StatusLocked, models.ErrorResponse(err.Error()))
			return
		}
		if !f.FileInfo().IsDir() && !overwrite {
			if _, err := os.Stat(target); err == nil {
				conflicts = append(conflicts, name)
			}
		}
	}
	if err := validateExpandedArchiveSize(destDir, expandedSize); err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse(err.Error()))
		return
	}
	if len(conflicts) > 0 {
		c.JSON(http.StatusConflict, gin.H{"success": false, "message": "以下文件已存在，确认覆盖？", "conflicts": conflicts})
		return
	}

	completed := 0
	for _, f := range r.File {
		target, name, skip, err := zipTargetForFile(basePath, destDir, f)
		if err != nil {
			c.JSON(http.StatusForbidden, models.ErrorResponse(extractionFailure(err, completed).Error()))
			return
		}
		if skip {
			continue
		}
		if err := checkFileLockWrite(lockSite, target, f.FileInfo().IsDir(), false); err != nil {
			c.JSON(http.StatusLocked, models.ErrorResponse(extractionFailure(err, completed).Error()))
			return
		}

		if f.FileInfo().IsDir() {
			if err := mkdirManagedPath(basePath, target, 0755, owner); err != nil {
				c.JSON(http.StatusInternalServerError, models.ErrorResponse(extractionFailure(fmt.Errorf("创建目录失败: %s", name), completed).Error()))
				return
			}
			completed++
			continue
		}

		if err := mkdirManagedPath(basePath, filepath.Dir(target), 0755, owner); err != nil {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse(extractionFailure(fmt.Errorf("创建目录失败: %s", name), completed).Error()))
			return
		}
		src, err := f.Open()
		if err != nil {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse("读取压缩包文件失败: "+name))
			return
		}
		writeErr := extractFileAtomically(basePath, target, owner, overwrite, lockSite, src)
		_ = src.Close()
		if writeErr != nil {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse(extractionFailure(fmt.Errorf("写入文件失败 %s: %w", name, writeErr), completed).Error()))
			return
		}
		completed++
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "解压完成"}))
}

func resolveTransferRequest(req fileTransferRequest) (int, string, string, string, string, []fileTransferItem, []string, error) {
	conflictPolicy, err := normalizeFileConflictPolicy(req.ConflictPolicy)
	if err != nil {
		return 0, "", "", "", "", nil, nil, err
	}
	destSiteID := req.SiteID
	if req.DestSiteID != nil {
		destSiteID = *req.DestSiteID
	}
	if req.SiteID != destSiteID && (req.SiteID == 0 || destSiteID == 0) {
		return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusBadRequest, "跨站复制/剪切仅支持网站目录")
	}

	srcBase, err := fileBasePath(req.SiteID)
	if err != nil {
		return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusNotFound, "源网站不存在")
	}
	destBase, err := fileBasePath(destSiteID)
	if err != nil {
		return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusNotFound, "目标网站不存在")
	}

	srcDir := filepath.Clean(filepath.Join(srcBase, req.SrcPath))
	destDir := filepath.Clean(filepath.Join(destBase, req.DestPath))
	if !isPathWithin(srcBase, srcDir) || !isPathWithin(destBase, destDir) {
		return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusForbidden, "路径越权")
	}

	items := make([]fileTransferItem, 0, len(req.Names))
	conflicts := []string{}
	skipped := []string{}
	for _, name := range req.Names {
		cleanName, err := cleanFileOperationName(name)
		if err != nil {
			return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusBadRequest, "%s", err.Error())
		}
		src := filepath.Clean(filepath.Join(srcDir, cleanName))
		dest := filepath.Clean(filepath.Join(destDir, cleanName))
		if !isPathWithin(srcBase, src) || !isPathWithin(destBase, dest) {
			return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusForbidden, "路径越权")
		}
		if isSamePath(src, dest) {
			return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusBadRequest, "源和目标相同: %s", cleanName)
		}
		if _, err := os.Stat(src); err != nil {
			if os.IsNotExist(err) {
				return 0, "", "", "", "", nil, nil, newFileTransferError(http.StatusNotFound, "源文件不存在: %s", cleanName)
			}
			return 0, "", "", "", "", nil, nil, err
		}
		item := fileTransferItem{name: cleanName, src: src, dest: dest}
		if _, err := os.Stat(dest); err == nil {
			switch conflictPolicy {
			case fileConflictPolicyOverwrite:
				item.conflict = true
				items = append(items, item)
			case fileConflictPolicySkip:
				skipped = append(skipped, cleanName)
			default:
				conflicts = append(conflicts, cleanName)
			}
			continue
		} else if !os.IsNotExist(err) {
			return 0, "", "", "", "", nil, nil, err
		}
		items = append(items, item)
	}
	if len(conflicts) > 0 {
		return 0, "", "", "", "", nil, nil, newFileTransferConflictError(conflicts)
	}
	return destSiteID, srcBase, destBase, srcDir, destDir, items, skipped, nil
}

func removeFileOrDir(base, path string, guard func(*fileMutationParent, string, os.FileInfo) error) error {
	parent, err := openFileMutationParent(base, path)
	if err != nil {
		return err
	}
	defer parent.close()
	name := filepath.Base(path)
	info, err := parent.dir.Lstat(name)
	if err != nil {
		return err
	}
	if guard != nil {
		if err := guard(parent, name, info); err != nil {
			return err
		}
	}
	if err := parent.checkUnchanged(); err != nil {
		return err
	}
	current, err := parent.dir.Lstat(name)
	if err != nil || !sameTransferEntry(info, current) {
		return errFileMutationChanged
	}
	if info.IsDir() {
		return parent.dir.RemoveAll(name)
	}
	return parent.dir.Remove(name)
}

func sameTransferEntry(before, after os.FileInfo) bool {
	return os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime()) && sameFileChangeTime(before, after)
}

func renameSitePath(siteID int, base, src, dest string, overwrite bool) error {
	if isSamePath(src, dest) || isPathWithin(src, dest) || isPathWithin(dest, src) {
		return fmt.Errorf("源与目标路径重叠")
	}
	source, err := openFileMutationParent(base, src)
	if err != nil {
		return err
	}
	defer source.close()
	target := source
	if filepath.Dir(src) != filepath.Dir(dest) {
		target, err = openFileMutationParent(base, dest)
		if err != nil {
			return err
		}
		defer target.close()
	}
	sourceName, destName := filepath.Base(src), filepath.Base(dest)
	info, err := source.dir.Lstat(sourceName)
	if err != nil {
		return err
	}
	if err := source.checkWrite(siteID, sourceName, info.IsDir(), true); err != nil {
		return err
	}
	if err := target.checkWrite(siteID, destName, info.IsDir(), false); err != nil {
		return err
	}
	if err := source.checkUnchanged(); err != nil {
		return err
	}
	if target != source {
		if err := target.checkUnchanged(); err != nil {
			return err
		}
	}
	current, err := source.dir.Lstat(sourceName)
	if err != nil || !os.SameFile(info, current) {
		return errFileMutationChanged
	}
	targetInfo, err := target.dir.Lstat(destName)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if targetInfo != nil && os.SameFile(info, targetInfo) {
		return errFileMutationChanged
	}
	if destName == "wp-config.php" && target.canonical == target.root.Name() && siteID != 0 && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
		return fmt.Errorf("请先收紧源配置文件权限，再移至网站根目录")
	}
	if overwrite && targetInfo != nil && info.IsDir() && targetInfo.IsDir() {
		entries, err := fs.ReadDir(source.dir.FS(), sourceName)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := renameSitePath(siteID, base, filepath.Join(src, entry.Name()), filepath.Join(dest, entry.Name()), true); err != nil {
				return err
			}
		}
		if err := source.checkUnchanged(); err != nil {
			return err
		}
		if err := source.checkWrite(siteID, sourceName, true, true); err != nil {
			return err
		}
		return executor.RemoveMergedDirectory(source.dir, sourceName, info)
	}
	if overwrite && targetInfo != nil && (info.IsDir() != targetInfo.IsDir()) {
		return fmt.Errorf("源和目标文件类型不匹配")
	}
	return executor.RenameRootedEntry(source.dir, sourceName, target.dir, destName, overwrite && targetInfo != nil)
}

func transferSuccessMessage(action string, processed int, skipped []string) string {
	msg := fmt.Sprintf("已%s %d 个项目", action, processed)
	if len(skipped) > 0 {
		msg += fmt.Sprintf("，已跳过 %d 个已存在项目", len(skipped))
	}
	return msg
}

func (h *FileHandler) Move(c *gin.Context) {
	var req fileTransferRequest
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Names) == 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数错误"))
		return
	}

	destSiteID, srcBase, destBase, _, _, items, skipped, err := resolveTransferRequest(req)
	if err != nil {
		respondFileTransferError(c, err)
		return
	}
	lease, admitted := beginFileMutation(c,
		fileMutationTarget{ID: req.SiteID, Root: srcBase},
		fileMutationTarget{ID: destSiteID, Root: destBase})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkTransferFileLock(req.SiteID, destSiteID, items, true); err != nil {
		if isFileLockWriteError(err) {
			c.JSON(http.StatusLocked, models.ErrorResponse(err.Error()))
		} else {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse(err.Error()))
		}
		return
	}

	if req.SiteID == destSiteID {
		for i, item := range items {
			if err := renameSitePath(req.SiteID, srcBase, item.src, item.dest, item.conflict); err != nil {
				log.Printf("移动失败 src=%s dest=%s: %v", item.src, item.dest, err)
				status := http.StatusConflict
				if isFileLockWriteError(err) {
					status = http.StatusLocked
				}
				c.JSON(status, models.ErrorResponse(fmt.Sprintf("移动中断，已完成 %d 项。请核对 %s 的源和目标：%v", i, item.name, err)))
				return
			}
		}
		c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": transferSuccessMessage("移动", len(items), skipped)}))
		return
	}
	owner, err := managedFileOwner(destSiteID)
	if err != nil {
		respondFileWriteError(c, err)
		return
	}
	for i, item := range items {
		if err := copyFileOrDirWithOverwrite(srcBase, destBase, item.src, item.dest, owner, item.conflict, fileCopyWriteGuard(destSiteID)); err != nil {
			log.Printf("跨站移动复制失败 src=%s dest=%s: %v", item.src, item.dest, err)
			c.JSON(http.StatusConflict, models.ErrorResponse(fmt.Sprintf("移动中断，源项目已保留。已完整复制 %d 项，当前项目：%s", i, item.name)))
			return
		}
	}
	if len(items) == 0 {
		c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": transferSuccessMessage("移动", 0, skipped)}))
		return
	}
	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"performed": "copy", "source_retained": true, "copied": len(items), "skipped": len(skipped), "message": i18n.TE(c.Request, "files.cross_site_move_copied", i18n.P{"count": strconv.Itoa(len(items))})}))
}

func (h *FileHandler) Copy(c *gin.Context) {
	var req fileTransferRequest
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Names) == 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("参数错误"))
		return
	}

	destSiteID, srcBase, destBase, _, _, items, skipped, err := resolveTransferRequest(req)
	if err != nil {
		respondFileTransferError(c, err)
		return
	}
	lease, admitted := beginFileMutation(c,
		fileMutationTarget{ID: req.SiteID, Root: srcBase},
		fileMutationTarget{ID: destSiteID, Root: destBase})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkTransferFileLock(req.SiteID, destSiteID, items, false); err != nil {
		if isFileLockWriteError(err) {
			c.JSON(http.StatusLocked, models.ErrorResponse(err.Error()))
		} else {
			c.JSON(http.StatusInternalServerError, models.ErrorResponse(err.Error()))
		}
		return
	}

	owner, err := managedFileOwner(destSiteID)
	if err != nil {
		respondFileWriteError(c, err)
		return
	}
	for _, item := range items {
		if err := copyFileOrDirWithOverwrite(srcBase, destBase, item.src, item.dest, owner, item.conflict, fileCopyWriteGuard(destSiteID)); err != nil {
			log.Printf("复制失败 src=%s dest=%s: %v", item.src, item.dest, err)
			if isFileLockWriteError(err) {
				respondFileWriteError(c, err)
			} else {
				c.JSON(http.StatusInternalServerError, models.ErrorResponse("复制失败"))
			}
			return
		}
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": transferSuccessMessage("复制", len(items), skipped)}))
}

func fileCopyWriteGuard(siteID int) func(string, bool) error {
	return func(path string, dir bool) error { return checkSiteFileLockWrite(siteID, path, dir, false) }
}

func copyFileOrDirWithOverwrite(srcBase, destBase, src, dest string, owner fileOwnership, overwrite bool, guards ...func(string, bool) error) error {
	root, err := openManagedFileRoot(srcBase)
	if err != nil {
		return err
	}
	defer root.Close()
	return copyRootedPath(root, destBase, src, dest, owner, overwrite, nil, guards...)
}

func copyRootedPath(sourceRoot *os.Root, destBase, src, dest string, owner fileOwnership, overwrite bool, ancestors []os.FileInfo, guards ...func(string, bool) error) error {
	if isSamePath(src, dest) {
		return fmt.Errorf("source and destination are same")
	}
	srcName, err := resolvedFilePathWithin(sourceRoot, src)
	if err != nil {
		return err
	}
	info, err := sourceRoot.Stat(srcName)
	if err != nil {
		return err
	}
	parent, err := openFileMutationParent(destBase, dest)
	if err != nil {
		return err
	}
	defer parent.close()
	name := filepath.Base(dest)
	authorize := func() error {
		for _, guard := range guards {
			if err := guard(dest, info.IsDir()); err != nil {
				return err
			}
			if parent.canonical != parent.requested {
				if err := guard(filepath.Join(parent.canonical, name), info.IsDir()); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := authorize(); err != nil {
		return err
	}
	targetName, err := resolvedFilePathWithin(parent.root, dest)
	if err != nil {
		return err
	}
	targetInfo, err := parent.root.Stat(targetName)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if targetInfo != nil && os.SameFile(info, targetInfo) {
		return errFileMutationChanged
	}
	if info.IsDir() {
		for _, ancestor := range ancestors {
			if os.SameFile(info, ancestor) {
				return fmt.Errorf("source contains a directory loop")
			}
		}
		ancestors = append(ancestors, info)
		if isPathWithin(src, dest) || isPathWithin(dest, src) {
			return fmt.Errorf("cannot copy directory into itself")
		}
		if targetInfo != nil && !targetInfo.IsDir() {
			return fmt.Errorf("cannot merge directory onto file")
		}
		if targetInfo == nil {
			if err := parent.checkUnchanged(); err != nil {
				return err
			}
			child, err := executor.EnsureRootDirectory(parent.dir, name, info.Mode().Perm(), owner)
			if err != nil {
				return err
			}
			child.Close()
		}
		entries, err := fs.ReadDir(sourceRoot.FS(), filepath.ToSlash(srcName))
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyRootedPath(sourceRoot, destBase, filepath.Join(src, e.Name()), filepath.Join(dest, e.Name()), owner, overwrite, ancestors, guards...); err != nil {
				return err
			}
		}
		return nil
	}
	if targetInfo != nil {
		if targetInfo.IsDir() {
			return fmt.Errorf("cannot overwrite directory with file")
		}
		if !overwrite {
			return os.ErrExist
		}
	}
	in, err := openRootRegularFile(sourceRoot, srcName)
	if err != nil {
		return err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil {
		return err
	}
	if !sameTransferEntry(info, opened) {
		return errFileMutationChanged
	}
	err = publishManagedFile(parent, name, owner, opened.Mode().Perm(), overwrite, func(dst io.Writer) error {
		_, err := io.Copy(dst, in)
		if err != nil {
			return err
		}
		after, err := in.Stat()
		if err != nil || !sameTransferEntry(opened, after) {
			return errFileMutationChanged
		}
		return nil
	}, authorize)
	return err
}

func (h *FileHandler) CreateDir(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	relPath := c.DefaultQuery("path", "/")

	var req struct {
		Name string `json:"name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("请输入目录名"))
		return
	}
	name := strings.TrimSpace(req.Name)
	if strings.ContainsAny(name, "/\\") {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("目录名不能包含路径分隔符"))
		return
	}

	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	basePath, err := fileBasePath(siteID)
	if err != nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}

	fullPath := filepath.Join(basePath, relPath, name)
	fullPath = filepath.Clean(fullPath)
	if !isPathWithin(basePath, fullPath) {
		c.JSON(http.StatusForbidden, models.ErrorResponse("路径越权"))
		return
	}
	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: siteID, Root: basePath})
	if !admitted {
		return
	}
	defer lease.Close()
	if err := checkSiteFileLockWrite(siteID, fullPath, true, false); err != nil {
		respondFileWriteError(c, err)
		return
	}

	owner, err := managedFileOwner(siteID)
	if err != nil {
		respondFileWriteError(c, err)
		return
	}
	if err := mkdirManagedPath(basePath, fullPath, 0755, owner); err != nil {
		log.Printf("创建目录失败 path=%s: %v", fullPath, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("创建目录失败"))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{"message": "目录创建成功"}))
}

func (h *FileHandler) FixPermissions(c *gin.Context) {
	siteIDStr := c.Query("site_id")
	siteID, err := strconv.Atoi(siteIDStr)
	if err != nil || siteID == 0 {
		c.JSON(http.StatusBadRequest, models.ErrorResponse("无效的网站ID"))
		return
	}

	site := getWebsiteByID(siteID)
	if site == nil {
		c.JSON(http.StatusNotFound, models.ErrorResponse("网站不存在"))
		return
	}
	if site.FileLockEnabled {
		task, queued := enqueueTask(c, executor.TaskSetFileLock, &executor.SetFileLockPayload{
			Site:    site,
			Enabled: true,
			Mode:    executor.EffectiveFileLockMode(site),
		})
		if !queued {
			return
		}
		result := <-task.ResultCh
		if !result.Success {
			log.Printf("文件锁定权限重应用失败 root=%s: %s", site.WebRoot, result.Message)
			c.JSON(http.StatusInternalServerError, models.ErrorResponse(result.Message))
			return
		}
		c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
			"message": "文件锁定权限已重新应用",
		}))
		return
	}

	lease, admitted := beginFileMutation(c, fileMutationTarget{ID: siteID, Root: site.WebRoot})
	if !admitted {
		return
	}
	defer lease.Close()
	site = getWebsiteByID(siteID)
	if site == nil || site.FileLockEnabled {
		c.JSON(http.StatusConflict, models.ErrorResponse("网站文件保护状态已变化，请刷新后重试"))
		return
	}
	if err := checkFileMigrationWrite(siteID); err != nil {
		c.JSON(http.StatusConflict, models.ErrorResponse(err.Error()))
		return
	}
	dirCount, fileCount, err := executor.RepairSiteFilePermissions(site)
	if err != nil {
		log.Printf("权限修复失败 root=%s: %v", site.WebRoot, err)
		c.JSON(http.StatusInternalServerError, models.ErrorResponse("权限修复失败"))
		return
	}

	c.JSON(http.StatusOK, models.SuccessResponse(gin.H{
		"message":    fmt.Sprintf("权限修复完成，目录 %d 个，文件 %d 个", dirCount, fileCount),
		"dir_count":  dirCount,
		"file_count": fileCount,
	}))
}
