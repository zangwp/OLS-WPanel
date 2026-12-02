package executor

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestHTTP01ChallengePublishesCompleteFileWithoutReplacingIt(t *testing.T) {
	webroot := t.TempDir()
	provider := &webrootProvider{webroot: webroot}
	t.Cleanup(provider.close)
	const token = "fixture-token"
	const authorization = "fixture-authorization"
	if err := provider.Present("example.test", token, authorization); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(webroot, ".well-known", "acme-challenge")
	other := &webrootProvider{webroot: webroot}
	t.Cleanup(other.close)
	if err := other.Present("example.test", token, "different fixture"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("challenge replacement was not rejected: %v", err)
	}
	if err := other.CleanUp("example.test", token, "different fixture"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != token {
		t.Fatalf("unexpected files after challenge publication: %v, %v", entries, err)
	}
	content, err := os.ReadFile(filepath.Join(dir, token))
	if err != nil || string(content) != authorization {
		t.Fatalf("challenge file changed: %q, %v", content, err)
	}
	if err := provider.CleanUp("example.test", token, authorization); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, token)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("challenge file remains after cleanup: %v", err)
	}
}

func TestHTTP01CleanupPreservesReplacement(t *testing.T) {
	webroot := t.TempDir()
	provider := &webrootProvider{webroot: webroot}
	t.Cleanup(provider.close)
	const token = "fixture-token"
	const authorization = "fixture-authorization"
	if err := provider.Present("example.test", token, authorization); err != nil {
		t.Fatal(err)
	}
	challenge := filepath.Join(webroot, ".well-known", "acme-challenge", token)
	if err := os.Rename(challenge, filepath.Join(webroot, "old-token")); err != nil {
		t.Fatal(err)
	}
	const replacement = "replacement"
	if err := os.WriteFile(challenge, []byte(replacement), 0644); err != nil {
		t.Fatal(err)
	}
	if err := provider.CleanUp("example.test", token, authorization); err == nil {
		t.Fatal("cleanup did not detect that the published file changed")
	}
	if err := provider.CleanUp("example.test", token, authorization); err != nil {
		t.Fatal(err)
	}
	if contents, err := os.ReadFile(challenge); err != nil || string(contents) != replacement {
		t.Fatalf("replacement challenge changed: %q, %v", contents, err)
	}
}
