package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/config"
	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

func TestSSLAutoRenewalEligibility(t *testing.T) {
	for name, tc := range map[string]struct {
		site *models.Website
		want bool
	}{
		"automatic active certificate": {site: &models.Website{Status: models.StatusActive, SSLCertSource: "auto"}, want: true},
		"paused website":               {site: &models.Website{Status: models.StatusPaused, SSLCertSource: "auto"}, want: false},
		"manual certificate":           {site: &models.Website{Status: models.StatusActive, SSLCertSource: "manual"}, want: false},
		"unknown legacy source":        {site: &models.Website{Status: models.StatusActive}, want: false},
		"migrated":                     {site: &models.Website{Status: models.StatusMigrated, SSLCertSource: "auto"}, want: false},
		"backup maintenance":           {site: &models.Website{Status: models.StatusBackupMaintenance, SSLCertSource: "auto"}, want: false},
		"missing website":              {site: nil, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := sslAutoRenewalEligible(tc.site); got != tc.want {
				t.Fatalf("eligible=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestManualCertificateTasksUseCurrentVHostUnderSiteLock(t *testing.T) {
	openTestDB(t)
	withSSLPublishStubs(t)
	withSSLRemoveStubs(t)
	root := t.TempDir()
	prevConfig := config.AppConfig
	config.AppConfig = &config.Config{Paths: config.PathsConfig{Certificates: root}}
	t.Cleanup(func() { config.AppConfig = prevConfig })
	const host = "manual.example.com"
	id := insertRegenTestWebsite(t, host, filepath.Join(root, "site.conf"), "active")
	stale := &models.Website{ID: id, Domain: host, PHPVersion: "8.5", SSLEnabled: false}
	db := database.GetDB()
	if _, err := db.Exec(`UPDATE websites SET php_version='',cdn_realip_enabled=1,access_log_mode='full',lsphp_max_children=19 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO cdn_realip_groups(id,name,provider,header_name,ip_ranges,enabled,description)
		VALUES(710,'manual-cert','custom','X-Forwarded-For','192.0.2.0/24',1,NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO website_cdn_realip_groups(website_id,group_id) VALUES(?,710)`, id); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(root, "source.pem"), filepath.Join(root, "source.key")
	pair, _ := securityTLSFixture(t, host, false)
	writeWebsiteTLSFixture(t, certPath, keyPath, pair)
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	install := &Task{Payload: &EnableSSLPayload{Site: stale, Mode: "manual", Certificate: string(cert), PrivateKey: string(key)}}
	remove := &Task{Payload: &RemoveSSLPayload{Site: stale}}
	var installs, removals int
	check := func(site *models.Website) {
		t.Helper()
		if !SiteOpLocked(id) || site.PHPVersion != "8.3" || site.LSPHPMaxChildren != 19 || site.AccessLogMode != "full" ||
			len(site.CDNRealIPGroups) != 1 || site.CDNRealIPGroups[0].ID != 710 || site.CDNRealIPGroups[0].Description != "" {
			t.Fatalf("did not preserve current settings under lock: %+v", site)
		}
	}
	applySSLOLSVHostConfig = func(site *models.Website, _, _ string) error { check(site); installs++; return nil }
	applyHTTPOLSVHostConfig = func(site *models.Website) error { check(site); removals++; return nil }
	if !TryAcquireSiteOpLock(id, "php_runtime") {
		t.Fatal("could not hold PHP operation")
	}
	blockedInstall, blockedRemove := executeEnableSSL(install), executeRemoveSSL(remove)
	ReleaseSiteOpLock(id)
	if blockedInstall.Success || blockedRemove.Success || installs != 0 || removals != 0 {
		t.Fatal("certificate changed during PHP operation")
	}
	for i := 0; i < 2; i++ {
		if result := executeEnableSSL(install); !result.Success || SiteOpLocked(id) {
			t.Fatalf("install/replace: %+v", result)
		}
	}
	// A domain-sync follow-up must not replace a manual certificate installed since enqueue.
	reissue := &Task{Payload: &EnableSSLPayload{Site: stale, Mode: "auto", Reissue: true}}
	if result := executeEnableSSL(reissue); result.Success || !strings.Contains(result.Message, "已变化") {
		t.Fatalf("reissue accepted obsolete certificate source: %+v", result)
	}
	if result := executeRemoveSSL(remove); !result.Success || installs != 2 || removals != 1 || SiteOpLocked(id) {
		t.Fatalf("remove: %+v, %d installs, %d removals", result, installs, removals)
	}
	// A failed CDN read must stop a later install or global regeneration before publication.
	if _, err := db.Exec(`ALTER TABLE website_cdn_realip_groups RENAME TO unavailable_cdn_bindings`); err != nil {
		t.Fatal(err)
	}
	if result := executeEnableSSL(install); result.Success || !strings.Contains(result.Message, "CDN") || installs != 2 || SiteOpLocked(id) {
		t.Fatalf("lost CDN read error: %+v", result)
	}
	if err := RegenerateSiteOLSConfig(id); err == nil || !strings.Contains(err.Error(), "CDN") {
		t.Fatalf("regeneration lost CDN read error: %v", err)
	}
}

func TestPHPSwitchRechecksPersistedVersionBeforeNoop(t *testing.T) {
	openTestDB(t)
	id := insertRegenTestWebsite(t, "switch.example.com", filepath.Join(t.TempDir(), "site.conf"), "active")
	if _, err := database.GetDB().Exec("UPDATE websites SET php_version='',ssl_enabled=1 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	stale := &models.Website{ID: id, PHPVersion: "8.5"}
	oldProbe := lsphpRuntimeHealthRead
	t.Cleanup(func() { lsphpRuntimeHealthRead = oldProbe })
	probes := 0
	lsphpRuntimeHealthRead = func(context.Context, LSPHPRuntime) LSPHPRuntimeHealth {
		probes++
		if !SiteOpLocked(id) {
			t.Fatal("PHP change attempted without exclusive site access")
		}
		return LSPHPRuntimeHealth{}
	}
	if err := updateSiteLSPHPRuntime(stale, LSPHPRuntime{Version: "8.5"}); !errors.Is(err, ErrLSPHPRuntimeNotReady) || probes != 1 {
		t.Fatalf("stale 8.5 bypassed change from persisted legacy 8.3: probes=%d, err=%v", probes, err)
	}
	if err := updateSiteLSPHPRuntime(stale, LSPHPRuntime{Version: "8.3"}); err != nil || probes != 1 {
		t.Fatalf("should have observed current 8.3: probes=%d, err=%v", probes, err)
	}
}

func TestSSLRenewalUsesCurrentWebsiteSettingsAndRechecksEligibility(t *testing.T) {
	openTestDB(t)
	withSSLPublishStubs(t)
	root := t.TempDir()
	prevConfig := config.AppConfig
	config.AppConfig = &config.Config{Paths: config.PathsConfig{Certificates: root}}
	t.Cleanup(func() { config.AppConfig = prevConfig })
	const host = "renew.example.com"
	id := insertRegenTestWebsite(t, host, filepath.Join(root, "site.conf"), "active")
	certDir := filepath.Join(root, host)
	if err := os.Mkdir(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(certDir, "fullchain.pem"), filepath.Join(certDir, "privkey.pem")
	pair, _ := securityTLSFixture(t, host, false)
	writeWebsiteTLSFixture(t, certPath, keyPath, pair)
	db := database.GetDB()
	if _, err := db.Exec(`UPDATE websites SET ssl_enabled=1,ssl_cert_source='auto',ssl_cert_path=?,ssl_key_path=? WHERE id=?`, certPath, keyPath, id); err != nil {
		t.Fatal(err)
	}
	candidates, err := listSSLRenewalCandidates()
	if err != nil || len(candidates) != 1 || candidates[0].id != id {
		t.Fatalf("candidates %v: %v", candidates, err)
	}

	// Simulate a settings change between the scheduler's scan and its exclusive lock.
	if _, err := db.Exec(`UPDATE websites SET access_log_mode='full',lsphp_max_children=32,
        litespeed_cache_ttl=1200,cdn_realip_enabled=1,aliases='www.renew.example.com' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	group, err := db.Exec(`INSERT INTO cdn_realip_groups(name,provider,header_name,ip_ranges,enabled)
        VALUES('Renewal test','custom','X-Forwarded-For','192.0.2.0/24',1)`)
	if err != nil {
		t.Fatal(err)
	}
	groupID, err := group.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO website_cdn_realip_groups(website_id,group_id) VALUES(?,?)`, id, groupID); err != nil {
		t.Fatal(err)
	}
	applyCalls := 0
	applySSLOLSVHostConfig = func(site *models.Website, cert, key string) error {
		applyCalls++
		if cert != certPath || key != keyPath {
			t.Fatal("incorrect published certificate paths")
		}
		vhost, err := olsVHostDataFromSiteChecked(site)
		if err != nil {
			return err
		}
		content, err := renderOLSVHostConfig(vhost)
		if err != nil {
			return err
		}
		for _, setting := range []string{"PHP_LSAPI_CHILDREN=32", "expireInSeconds        1200", "%{User-Agent}i", "www.renew.example.com"} {
			if !strings.Contains(content, setting) {
				t.Errorf("renewal discarded %q", setting)
			}
		}
		if !vhost.CDNRealIPEnabled || len(vhost.CDNRealIPRanges) != 1 || vhost.CDNRealIPRanges[0] != "192.0.2.0/24" {
			t.Errorf("renewal discarded CDN settings: %+v", vhost.CDNRealIPRanges)
		}
		return nil
	}
	issued := 0
	issue := func(domain, aliases, docRoot, stage string) (time.Time, error) {
		issued++
		if domain != host || aliases != "www.renew.example.com" {
			t.Fatal("stale issuance names")
		}
		writeWebsiteTLSFixture(t, filepath.Join(stage, "fullchain.pem"), filepath.Join(stage, "privkey.pem"), pair)
		return time.Now().Add(time.Hour), nil
	}
	threshold := time.Now().Add(30 * 24 * time.Hour)
	for _, state := range []string{"paused", "migrated", "active"} {
		if _, err := db.Exec("UPDATE websites SET status=? WHERE id=?", state, id); err != nil {
			t.Fatal(err)
		}
		renewed, err := renewDueSiteSSL(id, threshold, issue)
		if err != nil || (renewed == host) != (state == "active") {
			t.Fatalf("state %s, renewed %q: %v", state, renewed, err)
		}
	}
	// A certificate replaced after the initial scan also skips issuance.
	if renewed, err := renewDueSiteSSL(id, time.Now(), issue); err != nil || renewed != "" {
		t.Fatalf("fresh certificate renewed: %q, %v", renewed, err)
	}
	if _, err := db.Exec("UPDATE websites SET ssl_cert_source='manual' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if renewed, err := renewDueSiteSSL(id, threshold, issue); err != nil || renewed != "" {
		t.Fatalf("manual certificate renewed: %q, %v", renewed, err)
	}
	if issued != 1 || applyCalls != 1 {
		t.Fatalf("issued=%d applied=%d", issued, applyCalls)
	}
}

func TestEnqueueSSLRenewalRetriesTransientQueuePressure(t *testing.T) {
	previousEnqueue := enqueueSSLRenewalTask
	previousDelay := sslRenewalEnqueueRetryDelay
	previousWait := waitBeforeSSLRenewalRetry
	t.Cleanup(func() {
		enqueueSSLRenewalTask = previousEnqueue
		sslRenewalEnqueueRetryDelay = previousDelay
		waitBeforeSSLRenewalRetry = previousWait
	})

	attempts := 0
	enqueueSSLRenewalTask = func(context.Context) error {
		attempts++
		if attempts < 3 {
			return ErrTaskQueueFull
		}
		return nil
	}
	sslRenewalEnqueueRetryDelay = time.Second
	var waits []time.Duration
	waitBeforeSSLRenewalRetry = func(_ context.Context, delay time.Duration) error {
		waits = append(waits, delay)
		return nil
	}

	if err := enqueueSSLRenewalWithRetry(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 {
		t.Fatalf("attempts=%d, want 3", attempts)
	}
	if len(waits) != 2 || waits[0] != time.Second || waits[1] != 2*time.Second {
		t.Fatalf("retry waits=%v, want [1s 2s]", waits)
	}
}

func TestEnqueueSSLRenewalDoesNotRetryPermanentFailure(t *testing.T) {
	previousEnqueue := enqueueSSLRenewalTask
	previousWait := waitBeforeSSLRenewalRetry
	t.Cleanup(func() {
		enqueueSSLRenewalTask = previousEnqueue
		waitBeforeSSLRenewalRetry = previousWait
	})

	attempts := 0
	wantErr := errors.New("invalid task")
	enqueueSSLRenewalTask = func(context.Context) error {
		attempts++
		return wantErr
	}
	waitBeforeSSLRenewalRetry = func(context.Context, time.Duration) error {
		t.Fatal("permanent failure must not retry")
		return nil
	}
	if err := enqueueSSLRenewalWithRetry(context.Background()); !errors.Is(err, wantErr) || attempts != 1 {
		t.Fatalf("err=%v attempts=%d, want permanent error after one attempt", err, attempts)
	}
}

func TestEnqueueSSLRenewalKeepsRetryingThroughLongQueuePressure(t *testing.T) {
	previousEnqueue := enqueueSSLRenewalTask
	previousDelay := sslRenewalEnqueueRetryDelay
	previousWait := waitBeforeSSLRenewalRetry
	t.Cleanup(func() {
		enqueueSSLRenewalTask = previousEnqueue
		sslRenewalEnqueueRetryDelay = previousDelay
		waitBeforeSSLRenewalRetry = previousWait
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	enqueueSSLRenewalTask = func(context.Context) error {
		attempts++
		if attempts == 10 {
			cancel()
		}
		return ErrTaskQueueUnavailable
	}
	sslRenewalEnqueueRetryDelay = time.Second
	var waits []time.Duration
	waitBeforeSSLRenewalRetry = func(ctx context.Context, delay time.Duration) error {
		waits = append(waits, delay)
		return ctx.Err()
	}

	err := enqueueSSLRenewalWithRetry(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context cancellation after sustained pressure", err)
	}
	if attempts != 10 {
		t.Fatalf("attempts=%d, want retries beyond the old six-attempt limit", attempts)
	}
	if len(waits) != 10 {
		t.Fatalf("wait count=%d, want one bounded wait per rejected attempt", len(waits))
	}
	for _, delay := range waits {
		if delay > sslRenewalEnqueueMaxDelay {
			t.Fatalf("retry delay %v exceeded cap %v", delay, sslRenewalEnqueueMaxDelay)
		}
	}
	if waits[len(waits)-1] != sslRenewalEnqueueMaxDelay {
		t.Fatalf("last retry delay=%v, want capped %v", waits[len(waits)-1], sslRenewalEnqueueMaxDelay)
	}
}
