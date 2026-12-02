package handlers

import (
	"net/http"
	"testing"

	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/middleware"
	"golang.org/x/crypto/bcrypt"
)

func setupSettingsSessionTest(t *testing.T) (string, string) {
	t.Helper()
	setupBackupOverviewTestDB(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("old-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.GetDB().Exec(`INSERT INTO admin_users(id, username, password_hash) VALUES(1, 'admin', ?)`, string(hash)); err != nil {
		t.Fatal(err)
	}
	middleware.GlobalSessionStore.DeleteAll()
	t.Cleanup(middleware.GlobalSessionStore.DeleteAll)
	return middleware.GlobalSessionStore.Create("admin").Token, middleware.GlobalSessionStore.Create("admin").Token
}

func requireSessions(t *testing.T, tokens []string, present bool) {
	t.Helper()
	for _, token := range tokens {
		if got := middleware.GlobalSessionStore.Get(token); (got != nil) != present {
			t.Fatalf("session %s present=%t, want %t", token, got != nil, present)
		}
	}
}

func TestUpdateSettingsRevokesAllSessionsAfterUsernameChange(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"username":"renamed-admin","old_password":"old-password"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	requireSessions(t, []string{first, second}, false)
}

func TestUpdateSettingsChangesRestoredAdminWithNondefaultID(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	db := database.GetDB()
	if _, err := db.Exec("UPDATE admin_users SET id=7 WHERE username='admin'"); err != nil {
		t.Fatal(err)
	}
	response := updateSystemSetting(t, `{"username":"renamed-admin","old_password":"old-password","new_password":"new-password"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	var username, hash string
	if err := db.QueryRow("SELECT username, password_hash FROM admin_users WHERE id=7").Scan(&username, &hash); err != nil {
		t.Fatal(err)
	}
	if username != "renamed-admin" || bcrypt.CompareHashAndPassword([]byte(hash), []byte("new-password")) != nil {
		t.Fatal("restored administrator credentials did not change")
	}
	requireSessions(t, []string{first, second}, false)
}

func TestUpdateSettingsRequiresCurrentPasswordBeforeUsernameChange(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"username":"renamed-admin"}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var username string
	if err := database.GetDB().QueryRow(`SELECT username FROM admin_users WHERE id = 1`).Scan(&username); err != nil {
		t.Fatal(err)
	}
	if username != "admin" {
		t.Fatalf("username=%q, want admin", username)
	}
	requireSessions(t, []string{first, second}, true)
}

func TestUpdateSettingsDoesNotPartiallyChangeUsernameWhenPasswordIsWrong(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"username":"renamed-admin","old_password":"wrong-password","new_password":"new-password"}`)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var username string
	if err := database.GetDB().QueryRow(`SELECT username FROM admin_users WHERE id = 1`).Scan(&username); err != nil {
		t.Fatal(err)
	}
	if username != "admin" {
		t.Fatalf("username=%q, want admin", username)
	}
	requireSessions(t, []string{first, second}, true)
}

func TestUpdateSettingsDoesNotPartiallyChangeUsernameWhenNewPasswordIsTooShort(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"username":"renamed-admin","old_password":"old-password","new_password":"short"}`)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var username string
	if err := database.GetDB().QueryRow(`SELECT username FROM admin_users WHERE id = 1`).Scan(&username); err != nil {
		t.Fatal(err)
	}
	if username != "admin" {
		t.Fatalf("username=%q, want admin", username)
	}
	requireSessions(t, []string{first, second}, true)
}

func TestUpdateSettingsKeepsSessionsWhenUsernameIsUnchanged(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"username":"admin"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	requireSessions(t, []string{first, second}, true)
}

func TestUpdateSettingsRevokesAllSessionsAfterPasswordChange(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"old_password":"old-password","new_password":"new-password"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	requireSessions(t, []string{first, second}, false)
}

func TestUpdateSettingsKeepsSessionsWhenPasswordIsUnchanged(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"old_password":"old-password","new_password":"old-password"}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	requireSessions(t, []string{first, second}, true)
}

func TestUpdateSettingsKeepsSessionsWhenPasswordUpdateFails(t *testing.T) {
	first, second := setupSettingsSessionTest(t)
	recorder := updateSystemSetting(t, `{"old_password":"wrong-password","new_password":"new-password"}`)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	requireSessions(t, []string{first, second}, true)
}
