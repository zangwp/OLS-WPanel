package executor

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestNotificationTransportErrorsKeepCredentialsAndContentPrivate(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	err := sendBarkContext(context.Background(), client, "https://example.invalid/fixture-key", "fixture-title", "fixture-body")
	if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "fixture") {
		t.Fatalf("Bark transport error did not preserve a private timeout: %v", err)
	}
	for _, channel := range []string{"custom", "bark"} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := sendWebhookWithConfig(ctx, &WebhookConfig{Channel: channel, URL: "https://1.1.1.1/fixture-key?token=fixture-query"}, "fixture-title", "fixture-body")
		if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "fixture") {
			t.Fatalf("%s did not preserve a private cancellation: %v", channel, err)
		}
	}
	err = isSafeWebhookURLContext(context.Background(), "https://example.invalid/%zz/fixture-key")
	if err == nil || strings.Contains(err.Error(), "fixture") {
		t.Fatalf("invalid notification URL was not safely rejected: %v", err)
	}
}

func TestAIChatRedirectKeepsConfiguredEndpoint(t *testing.T) {
	source, err := http.NewRequest(http.MethodPost, "https://fixture.invalid/tenant/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		allow  bool
	}{
		{source.URL.String() + "/", true},
		{"https://other.invalid/tenant/chat/completions", false},
		{"https://fixture.invalid/different/chat/completions", false},
		{source.URL.String() + "?tenant=other", false},
	} {
		req, err := http.NewRequest(http.MethodPost, tc.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkAIChatRedirect(req, []*http.Request{source}) == nil; got != tc.allow {
			t.Errorf("%s allowed=%v, want %v", tc.target, got, tc.allow)
		}
	}
}

func TestOutboundRedirectsKeepSignedURLsPrivate(t *testing.T) {
	origin, err := http.NewRequest(http.MethodPost, "https://example.invalid/path?fixture-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	hook := safeWebhookClient()
	defer hook.CloseIdleConnections()
	for _, tc := range []struct {
		target string
		allow  bool
	}{
		{"https://example.invalid/next", true},
		{"https://different.invalid/next", false},
		{"http://example.invalid/next", false},
	} {
		next, err := http.NewRequest(http.MethodPost, tc.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		next.Header.Set("Referer", origin.URL.String())
		err = hook.CheckRedirect(next, []*http.Request{origin})
		if (err == nil) != tc.allow || (tc.allow && next.Header.Get("Referer") != "") {
			t.Fatalf("unexpected redirect handling for %s", tc.target)
		}
	}
	next, err := http.NewRequest(http.MethodGet, "https://downloads.wordpress.org/plugin/fixture.zip", nil)
	if err != nil {
		t.Fatal(err)
	}
	next.Header.Set("Referer", origin.URL.String())
	client := wpPluginUpdateDownloadClient()
	defer client.CloseIdleConnections()
	if err := client.CheckRedirect(next, []*http.Request{origin}); err != nil || next.Header.Get("Referer") != "" {
		t.Fatal("package redirect did not protect the signed source URL", err)
	}
}
