package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/zangwp/OLS-WPanel/internal/database"
)

func TestPanelUpdateCheckOnlyOffersInstallableVersions(t *testing.T) {
	setupBackupOverviewTestDB(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tag_name":"v2.02.10"}`)
	}))
	defer proxy.Close()
	if _, err := database.GetDB().Exec(`INSERT OR REPLACE INTO security_settings(skey,svalue) VALUES('github_proxy',?)`, proxy.URL); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.GET("/update/check", (&UpdateHandler{CurrentVersion: "v2.2.9"}).Check)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/update/check?fresh=1", nil))
	var result struct {
		Data struct {
			HasUpdate bool   `json:"has_update"`
			Error     string `json:"error"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != http.StatusOK || result.Data.HasUpdate || result.Data.Error == "" {
		t.Fatalf("ineligible version appeared installable or up to date: %d %s (%v)", response.Code, response.Body.String(), err)
	}
}

func TestPanelUpdateHTTPRequiresTargetFromConfirmation(t *testing.T) {
	router := gin.New()
	router.POST("/update/do", (&UpdateHandler{}).Update)
	for _, body := range []string{"", "{}", `{"target_version":""}`, `{"target_version":42}`} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/update/do?lang=en", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Reload the panel page") {
			t.Errorf("request %q: got %d %s", body, response.Code, response.Body.String())
		}
	}
}
