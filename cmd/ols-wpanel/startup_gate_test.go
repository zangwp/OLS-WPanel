package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPanelUpdateCandidateOnlyServesHealthUntilAcceptance(t *testing.T) {
	planPath := filepath.Join(t.TempDir(), "update_rollback.json")
	if err := os.WriteFile(planPath, []byte("pending"), 0o600); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	initialized := make(chan struct{})
	var served []string
	handler := gatePanelStartupHTTP(ready, initialized, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served = append(served, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	request := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	if health := request(http.MethodGet, "/healthz"); health.Code != http.StatusOK {
		t.Fatalf("health check blocked: %d", health.Code)
	}
	if ready := request(http.MethodGet, "/readyz"); ready.Code != http.StatusServiceUnavailable {
		t.Fatal("restore accepted while only maintenance health was available")
	}
	if pending := request(http.MethodPost, "/panel/api/settings"); pending.Code != http.StatusServiceUnavailable || pending.Header().Get("Retry-After") == "" {
		t.Fatalf("pending candidate accepted a write: status=%d headers=%v", pending.Code, pending.Header())
	}
	if err := os.Remove(planPath); err != nil {
		t.Fatal(err)
	}
	if err := waitForPanelAcceptance(context.Background(), planPath, nil, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	close(initialized)
	if probe := request(http.MethodGet, "/readyz"); probe.Code != http.StatusOK {
		t.Fatal("completed startup could not be verified before releasing ordinary HTTP")
	}
	if pending := request(http.MethodPost, "/panel/api/settings"); pending.Code != http.StatusServiceUnavailable {
		t.Fatal("normal requests must wait until startup recovery completes")
	}
	close(ready)
	if accepted := request(http.MethodPost, "/panel/api/settings"); accepted.Code != http.StatusOK {
		t.Fatalf("accepted candidate blocked a write: %d", accepted.Code)
	}
	if calls := strings.Join(served, ","); calls != "GET /healthz,GET /readyz,POST /panel/api/settings" {
		t.Fatalf("unexpected router calls: %s", calls)
	}
}

func TestPanelMaintenanceWaitsForAcceptanceOrShutdown(t *testing.T) {
	for _, decision := range []string{"accept", "rollback", "listener failure"} {
		t.Run(decision, func(t *testing.T) {
			plan := filepath.Join(t.TempDir(), "pending.json")
			if err := os.WriteFile(plan, []byte("pending"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			listenerErr := make(chan error, 1)
			accepted := make(chan error, 1)
			go func() { accepted <- waitForPanelAcceptance(ctx, plan, listenerErr, time.Millisecond) }()
			select {
			case err := <-accepted:
				t.Fatalf("pending plan released workers: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			switch decision {
			case "accept":
				if err := os.Remove(plan); err != nil {
					t.Fatal(err)
				}
			case "rollback":
				cancel()
			default:
				listenerErr <- errors.New("listener failed")
			}
			select {
			case err := <-accepted:
				if (err == nil) != (decision == "accept") {
					t.Fatalf("decision=%s result=%v", decision, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("acceptance did not resolve")
			}
		})
	}
}
