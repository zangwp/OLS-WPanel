//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zangwp/OLS-WPanel/internal/models"
)

func TestSiteBackupDetachedMountRecoveryLinux(t *testing.T) {
	if os.Getenv("OLS_WPANEL_TEST_MOUNT") != "1" {
		t.Skip("requires CAP_SYS_ADMIN in a private mount namespace")
	}
	ctx := context.Background()
	base := t.TempDir()
	site := &models.Website{ID: 1, Domain: "example.com", WebRoot: filepath.Join(base, "site")}
	if err := os.Mkdir(site.WebRoot, 0700); err != nil {
		t.Fatal(err)
	}
	initial := newSiteBackupManifest(site, "create")
	dir := filepath.Join(base, initial.ID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := &siteBackupFreeze{site: site, manifest: initial, dir: dir}
	realPersist := siteBackupPersistManifest
	t.Cleanup(func() {
		siteBackupPersistManifest = realPersist
		_ = unmountSiteBackupReadOnly(site.WebRoot, 0, initial.MountUniqueID, initial.MountBootID)
	})

	interrupted := errors.New("fixture interrupted")
	siteBackupPersistManifest = func(string, *models.SiteBackupManifest) error { return interrupted }
	if err := f.readOnly(ctx); !errors.Is(err, interrupted) {
		t.Fatalf("failed intent did not stop mount: %v", err)
	}
	if id, err := siteBackupMountID(site.WebRoot); err != nil || id != 0 {
		t.Fatalf("mount exists after failed intent: %d %v", id, err)
	}

	siteBackupPersistManifest = func(dir string, m *models.SiteBackupManifest) error {
		if m.Phase == "frozen_readonly" {
			return interrupted
		}
		return realPersist(dir, m)
	}
	if err := f.readOnly(ctx); !errors.Is(err, interrupted) {
		t.Fatalf("expected failure after attach: %v", err)
	}
	if id, err := siteBackupMountID(site.WebRoot); err != nil || id == 0 {
		t.Fatalf("expected attached mount: %d %v", id, err)
	}
	if err := os.WriteFile(filepath.Join(site.WebRoot, "blocked"), []byte("read only"), 0600); err == nil {
		t.Fatal("attached site mount is writable")
	}
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recovered models.SiteBackupManifest
	if err := json.Unmarshal(data, &recovered); err != nil {
		t.Fatal(err)
	}
	if recovered.Phase != "readonly_mount_intent" || recovered.MountUniqueID == 0 || !validSiteBackupID(recovered.MountBootID) {
		t.Fatalf("no durable attach intent: %+v", recovered)
	}
	if err := unmountSiteBackupReadOnly(site.WebRoot, 0, recovered.MountUniqueID, "unrelated boot"); err == nil {
		t.Fatal("mount unexpectedly released using the wrong boot identity")
	}
	siteBackupPersistManifest = realPersist
	refreshed := &siteBackupFreeze{site: site, manifest: &recovered, dir: dir}
	if err := refreshed.releaseReadOnly(); err != nil {
		t.Fatal(err)
	}
	if id, err := siteBackupMountID(site.WebRoot); err != nil || id != 0 {
		t.Fatalf("mount survives recovery: %d %v", id, err)
	}
	if err := os.WriteFile(filepath.Join(site.WebRoot, "recovered"), []byte("writable"), 0600); err != nil {
		t.Fatal(err)
	}
}
