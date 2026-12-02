package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// Non-health requests remain gated even after plan removal, until startup
// recovery has finished and the workers can accept requests.
func gatePanelStartupHTTP(ready, initialized <-chan struct{}, pending bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-ready:
		default:
			probe := r.URL.Path == "/healthz"
			if r.URL.Path == "/readyz" {
				select {
				case <-initialized:
					probe = true
				default:
				}
			}
			if !pending || r.Method != http.MethodGet || !probe {
				w.Header().Set("Retry-After", "3")
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "The panel is waiting for maintenance verification.", http.StatusServiceUnavailable)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func waitForPanelAcceptance(ctx context.Context, planPath string, serverErr <-chan error, interval time.Duration) error {
	return waitForPanelDecision(ctx, func() (bool, error) {
		_, err := os.Lstat(planPath)
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}, serverErr, interval)
}

func waitForPanelDecision(ctx context.Context, decision func() (bool, error), serverErr <-chan error, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if accepted, err := decision(); err != nil || accepted {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-serverErr:
			return fmt.Errorf("verification listener exited: %w", err)
		case <-ticker.C:
		}
	}
}
