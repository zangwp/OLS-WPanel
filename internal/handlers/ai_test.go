package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/executor"
	"github.com/zangwp/OLS-WPanel/internal/models"
	_ "modernc.org/sqlite"
)

func TestDiagnoseRejectsLogAnalysisWithoutLogContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "id", Value: "1"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/websites/1/ai/diagnose", bytes.NewBufferString(`{"symptom":"log_analysis"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	(&AIHandler{}).Diagnose(c)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "日志分析页面") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDiagnoseSendsPreparedPromptAndRestoresAliases(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() {
		database.DB = oldDB
		db.Close()
	})
	if err := database.RunMigrations(); err != nil {
		t.Fatal(err)
	}
	result, err := db.Exec(`INSERT INTO websites (name,domain,system_user,web_root,log_dir,db_name,db_user,lsphp_socket_path,ols_vhost_config_path)
		VALUES ('AI Privacy','privacy.example','wp_privacy','/www/wwwroot/privacy.example','/tmp/privacy-logs','wp_privacy','wp_privacy','/tmp/privacy-pool.conf','/tmp/privacy-openlitespeed.conf')`)
	if err != nil {
		t.Fatal(err)
	}
	siteID, _ := result.LastInsertId()
	if _, err := db.Exec(`UPDATE ai_settings SET enabled=1,api_key='test-key' WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	oldBuild, oldCall := buildAIDiagnosticPrompt, callAIChat
	t.Cleanup(func() { buildAIDiagnosticPrompt, callAIChat = oldBuild, oldCall })
	buildAIDiagnosticPrompt = func(_ context.Context, _ *models.Website, _, question string) (string, string, error) {
		return "system", `198.51.100.8 token=secret /www/wwwroot/privacy.example/error.log 2001:db8::8 ` + question, nil
	}
	var sentPrompt string
	callAIChat = func(_ context.Context, _ *models.AISettings, _, userPrompt string) (string, int64, error) {
		sentPrompt = userPrompt
		return "IP-01 diagnosis", 1, nil
	}

	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Params = gin.Params{{Key: "id", Value: fmt.Sprint(siteID)}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/websites/1/ai/diagnose", bytes.NewBufferString(`{"symptom":"site_500"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	(&AIHandler{}).Diagnose(c)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	for _, forbidden := range []string{"198.51.100.8", "2001:db8::8", "token=secret", "/www/wwwroot/privacy.example"} {
		if strings.Contains(sentPrompt, forbidden) {
			t.Fatalf("CallAIChat received sensitive value %q: %s", forbidden, sentPrompt)
		}
	}
	for _, want := range []string{"IP-01", "IP-02", "token=[redacted]", "/site/error.log"} {
		if !strings.Contains(sentPrompt, want) {
			t.Fatalf("CallAIChat prompt missing %q: %s", want, sentPrompt)
		}
	}
	var rawText string
	if err := db.QueryRow(`SELECT raw_text FROM ai_sessions ORDER BY id DESC LIMIT 1`).Scan(&rawText); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawText, "198.51.100.8") || strings.Contains(rawText, "IP-01") {
		t.Fatalf("stored response did not restore local IP alias: %s", rawText)
	}

	for _, symptom := range []string{models.AIDiagnosisSite500, models.AIDiagnosisWPAdminDown, models.AIDiagnosisSSLFailure,
		models.AIDiagnosisDBConnection, models.AIDiagnosisCacheIssue, models.AIDiagnosisPerformance, models.AIDiagnosisCustom} {
		t.Run(symptom, func(t *testing.T) {
			question := ""
			if symptom == models.AIDiagnosisCustom {
				question = `更新后后台变慢 token=initial-secret Authorization: Bearer header-secret {"api_key":"json-secret"}`
			}
			request, _ := json.Marshal(models.AIDiagnoseRequest{Symptom: symptom, Question: question})
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			ctx.Params = gin.Params{{Key: "id", Value: fmt.Sprint(siteID)}}
			ctx.Request = httptest.NewRequest(http.MethodPost, "/api/websites/1/ai/diagnose", bytes.NewReader(request))
			ctx.Request.Header.Set("Content-Type", "application/json")
			(&AIHandler{}).Diagnose(ctx)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var sessionID int
			if err := db.QueryRow(`SELECT id FROM ai_sessions ORDER BY id DESC LIMIT 1`).Scan(&sessionID); err != nil {
				t.Fatal(err)
			}
			detail, err := loadAISessionDetail(int(siteID), sessionID)
			if err != nil {
				t.Fatal(err)
			}
			if detail.Symptom != symptom {
				t.Fatalf("symptom=%s", detail.Symptom)
			}
			if question == "" && detail.Question != "" {
				t.Fatalf("old request acquired question: %s", detail.Question)
			}
			if question != "" {
				for _, forbidden := range []string{"initial-secret", "header-secret", "json-secret"} {
					if strings.Contains(sentPrompt+detail.ContextJSON+detail.Question, forbidden) {
						t.Fatalf("secret leaked: %s", forbidden)
					}
				}
				if strings.Count(sentPrompt, "更新后后台变慢") != 1 || !strings.Contains(detail.Question, "更新后后台变慢") {
					t.Fatalf("question not retained exactly once: prompt=%s detail=%s", sentPrompt, detail.Question)
				}
			}
		})
	}
}

func TestDiagnoseRejectsMissingAndOversizedQuestionsBeforeCollecting(t *testing.T) {
	for _, req := range []models.AIDiagnoseRequest{
		{Symptom: models.AIDiagnosisCustom},
		{Symptom: models.AIDiagnosisCustom, Question: " \n\t "},
		{Symptom: models.AIDiagnosisCustom, Question: strings.Repeat("问", models.AIDiagnosisQuestionMaxChars+1)},
		{Symptom: models.AIDiagnosisSite500, Question: strings.Repeat("q", models.AIDiagnosisQuestionMaxChars+1)},
	} {
		body, _ := json.Marshal(req)
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Params = gin.Params{{Key: "id", Value: "1"}}
		ctx.Request = httptest.NewRequest(http.MethodPost, "/api/websites/1/ai/diagnose", bytes.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		(&AIHandler{}).Diagnose(ctx)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestLoadAISessionDetailRejectsCrossSiteSession(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE ai_sessions (
		id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL, symptom TEXT NOT NULL, status TEXT NOT NULL,
		risk_level TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', report_json TEXT NOT NULL DEFAULT '',
		raw_text TEXT NOT NULL DEFAULT '', error_message TEXT NOT NULL DEFAULT '', prompt_chars INTEGER NOT NULL DEFAULT 0,
		response_chars INTEGER NOT NULL DEFAULT 0, context_type TEXT NOT NULL DEFAULT '', context_id INTEGER NOT NULL DEFAULT 0,
		context_json TEXT NOT NULL DEFAULT '', focus_kind TEXT NOT NULL DEFAULT '', focus_value TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO ai_sessions(id,site_id,symptom,status) VALUES(10,1,'site_500','completed')`); err != nil {
		t.Fatal(err)
	}
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = oldDB })
	if _, err := loadAISessionDetail(2, 10); err != sql.ErrNoRows {
		t.Fatalf("cross-site session error=%v, want sql.ErrNoRows", err)
	}
}

func TestAIUserErrorSuggestsLogDownloadOnlyForLargeLogTimeout(t *testing.T) {
	err := &executor.AIProviderError{Type: "timeout", Message: "timeout"}
	large := aiUserErrorWithContext("zh-CN", err, 9000, true)
	if !strings.Contains(large, "下载对应日志文件") || !strings.Contains(large, "网页端 AI") {
		t.Fatalf("large log timeout message = %q", large)
	}
	if got := aiUserErrorWithContext("zh-CN", err, 9000, false); strings.Contains(got, "下载") {
		t.Fatalf("non-log timeout should not suggest download: %q", got)
	}
	if got := aiUserErrorWithContext("zh-CN", errors.New("network"), 9000, true); strings.Contains(got, "下载") {
		t.Fatalf("non-provider timeout should not suggest download: %q", got)
	}
}

func TestNormalizeAISettingsDefaultsDeepSeekV4Pro(t *testing.T) {
	settings, err := normalizeAISettingsRequest(models.AISettingsRequest{
		Enabled: true,
	}, nil, "zh-CN")
	if err != nil {
		t.Fatalf("normalizeAISettingsRequest() error = %v", err)
	}
	if settings.Provider != "deepseek" {
		t.Fatalf("provider = %q, want deepseek", settings.Provider)
	}
	if settings.BaseURL != "https://api.deepseek.com" {
		t.Fatalf("base url = %q, want DeepSeek base url", settings.BaseURL)
	}
	if settings.Model != "deepseek-v4-pro" {
		t.Fatalf("model = %q, want deepseek-v4-pro", settings.Model)
	}
	if settings.TimeoutSeconds != 180 {
		t.Fatalf("timeout = %d, want 180", settings.TimeoutSeconds)
	}
}

func TestNormalizeAISettingsRejectsUnknownProvider(t *testing.T) {
	_, err := normalizeAISettingsRequest(models.AISettingsRequest{Provider: "bad"}, nil, "zh-CN")
	if err == nil {
		t.Fatal("expected unknown provider to be rejected")
	}
}

func TestNormalizeAISettingsCapsTimeout(t *testing.T) {
	settings, err := normalizeAISettingsRequest(models.AISettingsRequest{TimeoutSeconds: 999}, nil, "zh-CN")
	if err != nil {
		t.Fatalf("normalizeAISettingsRequest() error = %v", err)
	}
	if settings.TimeoutSeconds != aiProviderMaxTimeoutSeconds {
		t.Fatalf("timeout = %d, want %d", settings.TimeoutSeconds, aiProviderMaxTimeoutSeconds)
	}
}

func TestAIStoredKeyIsBoundToProviderAndEndpoint(t *testing.T) {
	current := &models.AISettings{Provider: "openai_compatible", BaseURL: "https://example.invalid/v1/", APIKey: "fixture-existing-key"}
	req := models.AISettingsRequest{Provider: current.Provider, BaseURL: "https://example.invalid/v1", Model: "new-model"}
	settings, err := normalizeAISettingsRequest(req, current, "zh-CN")
	if err != nil || settings.APIKey != current.APIKey {
		t.Fatal("editing the model lost the saved key", err)
	}
	for _, req := range []models.AISettingsRequest{
		{Provider: "openai", BaseURL: current.BaseURL},
		{Provider: current.Provider, BaseURL: "https://other.invalid/v1"},
		{Provider: current.Provider, BaseURL: "https://example.invalid/other", APIKey: maskAIKey(current.APIKey)},
	} {
		if _, err := normalizeAISettingsRequest(req, current, "en-US"); err == nil {
			t.Fatal("changing the endpoint must require a new key")
		}
		req.APIKey = "fixture-new-key"
		settings, err := normalizeAISettingsRequest(req, current, "en-US")
		if err != nil || settings.APIKey != req.APIKey {
			t.Fatal("explicit replacement key was not accepted", err)
		}
	}
}

func TestAISettingsPreserveConcurrentKeyRotation(t *testing.T) {
	setupAIRetentionDB(t)
	old, err := loadAISettings()
	if err != nil {
		t.Fatal(err)
	}
	rotated := *old
	rotated.APIKey = "fixture-rotated-key"
	if err := saveAISettings(&rotated, old); err != nil {
		t.Fatal(err)
	}
	if err := saveAISettings(old, old); !errors.Is(err, errAICredentialsChanged) {
		t.Fatalf("stale save returned %v", err)
	}
	current, err := loadAISettings()
	if err != nil || current.APIKey != rotated.APIKey {
		t.Fatal("the newer key was lost", err)
	}
}

func TestMaskAIKey(t *testing.T) {
	if got := maskAIKey("sk-1234567890"); got != "sk-1...7890" {
		t.Fatalf("maskAIKey() = %q", got)
	}
	if got := maskAIKey(""); got != "" {
		t.Fatalf("empty mask = %q, want empty", got)
	}
}

func TestAIMessagesPersistAndListNewestInAscendingOrder(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE ai_messages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		session_id INTEGER NOT NULL,
		role TEXT NOT NULL DEFAULT '',
		content TEXT NOT NULL DEFAULT '',
		prompt_chars INTEGER NOT NULL DEFAULT 0,
		response_chars INTEGER NOT NULL DEFAULT 0,
		error_message TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	oldDB := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = oldDB })

	for i := 1; i <= 5; i++ {
		if _, err := createAIMessage(10, "user", fmt.Sprintf("msg-%d", i), 0, 0, ""); err != nil {
			t.Fatalf("createAIMessage(%d): %v", i, err)
		}
	}
	messages, err := listAIMessages(10, 3)
	if err != nil {
		t.Fatalf("listAIMessages() error = %v", err)
	}
	got := []string{}
	for _, msg := range messages {
		got = append(got, msg.Content)
	}
	want := []string{"msg-3", "msg-4", "msg-5"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("messages = %v, want %v", got, want)
	}
}
