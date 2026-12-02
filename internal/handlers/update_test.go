package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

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
