package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/zangwp/OLS-WPanel/internal/config"
)

func TestDownloadDBBackupValidatesFilename(t *testing.T) {
	gin.SetMode(gin.TestMode)

	backupRoot := t.TempDir()
	backupDir := filepath.Join(backupRoot, "panel-db")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatalf("mkdir backup dir: %v", err)
	}
	filename := "panel_20260107_023000.db"
	if err := os.WriteFile(filepath.Join(backupDir, filename), []byte("backup"), 0600); err != nil {
		t.Fatalf("write backup: %v", err)
	}

	oldConfig := config.AppConfig
	config.AppConfig = &config.Config{Panel: config.PanelConfig{BackupDir: backupRoot}}
	t.Cleanup(func() { config.AppConfig = oldConfig })

	router := gin.New()
	handler := &SettingsHandler{}
	router.GET("/api/settings/db-backup/:filename/download", handler.DownloadDBBackup)

	req := httptest.NewRequest(http.MethodGet, "/api/settings/db-backup/"+filename+"/download", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("valid download status = %d, want %d", w.Code, http.StatusOK)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, filename) {
		t.Fatalf("Content-Disposition = %q, want filename %q", cd, filename)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/settings/db-backup/evil.db/download", nil)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid download status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestBackupFileDownloadChecksTypeAndKeepsByteRanges(t *testing.T) {
	dir := t.TempDir()
	name := "snapshot.db"
	path := filepath.Join(dir, name)
	router := gin.New()
	router.GET("/download", func(c *gin.Context) { serveBackupFile(c, path, name) })
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if localFileExists(path) {
		t.Fatal("overview reported a directory as a downloadable backup")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/download", nil))
	if w.Code != http.StatusNotFound || w.Header().Get("Content-Disposition") != "" {
		t.Fatalf("directory response: %d, %v", w.Code, w.Header())
	}
	if err := os.Rename(path, filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("backup"), 0600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/download", nil)
	req.Header.Set("Range", "bytes=1-3")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusPartialContent || w.Body.String() != "ack" ||
		w.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), name) {
		t.Fatalf("range response: %d, %q, %v", w.Code, w.Body.String(), w.Header())
	}
}
