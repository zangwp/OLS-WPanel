package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/executor"
)

func TestCacheSettingEndpointsShareSiteOperation(t *testing.T) {
	setupCacheHelperTestDB(t)
	oldUpdate := updateSiteLiteSpeedCache
	var publications int
	updateSiteLiteSpeedCache = func(id, enabled, ttl int) error {
		if id != 1 || !executor.SiteOpLocked(id) || ttl != 600 {
			t.Fatalf("unexpected publication id=%d ttl=%d", id, ttl)
		}
		publications++
		return nil
	}
	t.Cleanup(func() { updateSiteLiteSpeedCache = oldUpdate })
	router := gin.New()
	router.PUT("/api/cache", (&CacheHelperHandler{}).UpdateCacheSettings)
	router.PUT("/api/sites/:id/cache", (&WebsiteHandler{}).UpdateCache)
	for _, path := range []string{"/api/cache", "/api/sites/1/cache"} {
		send := func() int {
			req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(`{"domain":"example.com","ttl":600}`))
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-OLS-WPanel-Key", "secret")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			return rec.Code
		}
		if !executor.TryAcquireSiteOpLock(1, "wp_settings") {
			t.Fatal("could not start optimizer operation")
		}
		busy := send()
		executor.ReleaseSiteOpLock(1)
		if busy != http.StatusConflict || send() != http.StatusOK || executor.SiteOpLocked(1) {
			t.Fatalf("cache setting operation did not recover after conflict for %s", path)
		}
	}
	if publications != 2 {
		t.Fatalf("publications=%d, want one successful update per endpoint", publications)
	}
}

func TestUpdateCacheSettingsReportsOpenLiteSpeedPublishFailure(t *testing.T) {
	setupCacheHelperTestDB(t)
	oldUpdate := updateSiteLiteSpeedCache
	updateSiteLiteSpeedCache = func(siteID, enabled, ttl int) error {
		if siteID != 1 || enabled != 0 || ttl != 600 {
			t.Fatalf("update args=(%d,%d,%d)", siteID, enabled, ttl)
		}
		return errors.New("openlitespeed reload failed")
	}
	t.Cleanup(func() { updateSiteLiteSpeedCache = oldUpdate })

	router := gin.New()
	router.PUT("/api/cache", (&CacheHelperHandler{}).UpdateCacheSettings)
	req := httptest.NewRequest(http.MethodPut, "/api/cache", strings.NewReader(`{"domain":"example.com","ttl":600}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OLS-WPanel-Key", "secret")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "未生效") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestClearByDomainReportsCacheClearFailure(t *testing.T) {
	setupCacheHelperTestDB(t)
	oldClear := clearSiteCache
	clearSiteCache = func(siteID int) error {
		if siteID != 1 {
			t.Fatalf("siteID=%d", siteID)
		}
		return errors.New("openlitespeed reload failed")
	}
	t.Cleanup(func() { clearSiteCache = oldClear })

	router := gin.New()
	router.POST("/api/cache/clear", (&CacheHelperHandler{}).ClearByDomain)
	req := httptest.NewRequest(http.MethodPost, "/api/cache/clear", strings.NewReader(`{"domain":"example.com"}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OLS-WPanel-Key", "secret")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "未清除") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFindByDomainReturnsManagedSecurityStatuses(t *testing.T) {
	setupCacheHelperTestDB(t)
	if _, err := database.GetDB().Exec(`UPDATE websites SET password_reset_mode='admin' WHERE domain='example.com'`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.GetDB().Exec(`INSERT INTO site_wp_anomaly_state(site_id,enabled,last_success,last_error) VALUES(1,1,123,'')`); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.GET("/api/sites/find", (&CacheHelperHandler{}).FindByDomain)
	req := httptest.NewRequest(http.MethodGet, "/api/sites/find?domain=example.com", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-OLS-WPanel-Key", "secret")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Success bool `json:"success"`
		Data    struct {
			AnomalyMonitorStatus string `json:"anomaly_monitor_status"`
			PasswordResetMode    string `json:"password_reset_mode"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Success || response.Data.AnomalyMonitorStatus != "active" || response.Data.PasswordResetMode != "admin" {
		t.Fatalf("response=%+v", response)
	}
}

func TestCacheHelperAPIKeyRequiresLocalhost(t *testing.T) {
	setupCacheHelperTestDB(t)
	handler := &CacheHelperHandler{}

	local := cacheHelperContext("127.0.0.1:12345", "secret")
	if !handler.checkAPIKey("example.com", local) {
		t.Fatal("local request with valid key should be allowed")
	}

	remote := cacheHelperContext("203.0.113.10:12345", "secret")
	if handler.checkAPIKey("example.com", remote) {
		t.Fatal("remote request with valid key should be rejected")
	}

	missingKey := cacheHelperContext("127.0.0.1:12345", "")
	if handler.checkAPIKey("example.com", missingKey) {
		t.Fatal("local request without key should be rejected")
	}
}

func setupCacheHelperTestDB(t *testing.T) {
	t.Helper()
	oldDB := database.DB
	if err := database.Open(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := database.RunMigrations(); err != nil {
		t.Fatalf("migrate db: %v", err)
	}
	t.Cleanup(func() {
		database.Close()
		database.DB = oldDB
	})

	_, err := database.GetDB().Exec(`
		INSERT INTO websites (
			name, domain, aliases, status, system_user, web_root, log_dir,
			db_name, db_user, lsphp_socket_path, ols_vhost_config_path, site_type, plugin_api_key
		) VALUES (
			'example', 'example.com', '', 'active', 'wp_example', '/www/wwwroot/example.com', '/www/wwwlogs/example.com',
			'db_example', 'user_example', '/tmp/lshttpd/example.sock', '/etc/openlitespeed/sites-available/example.conf',
			'wordpress', 'secret'
		)
	`)
	if err != nil {
		t.Fatalf("insert website: %v", err)
	}
}

func cacheHelperContext(remoteAddr, apiKey string) *gin.Context {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodGet, "/api/sites/find?domain=example.com", nil)
	req.RemoteAddr = remoteAddr
	if apiKey != "" {
		req.Header.Set("X-OLS-WPanel-Key", apiKey)
	}
	c.Request = req
	return c
}
