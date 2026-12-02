package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/zangwp/OLS-WPanel/internal/database"
	"github.com/zangwp/OLS-WPanel/internal/models"
)

func TestVHostWritersSerializeOnlyTheSameSite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := lockSiteVHostWrite(7)
		finished := make(chan struct{})
		go func() {
			unlock := lockSiteVHostWrite(7)
			unlock()
			close(finished)
		}()
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("second writer entered during publication")
		default:
		}
		unlockOther := lockSiteVHostWrite(8)
		unlockOther()
		release()
		<-finished
		if _, ok := vhostWriters.Load(7); ok {
			t.Fatal("finished site retained its writer slot")
		}
	})
}

func withPausedConfigurationTestDB(t *testing.T) {
	t.Helper()
	openTestDB(t)
	db := database.GetDB()
	id := insertRegenTestWebsite(t, "example.com", filepath.Join(t.TempDir(), "site.conf"), "paused")
	if _, err := db.Exec(`UPDATE websites SET id=7, site_type='php' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO site_migration_peers(id) VALUES('peer');
		INSERT INTO site_migration_batches(id,peer_id,direction) VALUES('batch','peer','source');
		INSERT INTO site_migration_sites(id,batch_id,source_domain,target_domain,site_type)
		VALUES('migration_0000001','batch','example.com','example.com','php')`); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateDomainsRejectsActiveMigrationBeforeConfigurationChanges(t *testing.T) {
	withPausedConfigurationTestDB(t)
	if _, err := database.GetDB().Exec(`UPDATE websites SET status='active' WHERE id=7;
		INSERT INTO site_migration_locks(domain,site_id,migration_site_id,direction,status)
		VALUES ('example.com',7,'migration_0000001','source','active')`); err != nil {
		t.Fatal(err)
	}
	result := executeUpdateDomains(&Task{Payload: &UpdateDomainsPayload{
		Site:      &models.Website{ID: 7, Domain: "example.com"},
		NewDomain: "new.example.com",
	}})
	if result.Success || !strings.Contains(result.Message, "迁移") {
		t.Fatalf("result=%+v", result)
	}
}

func TestSetDocumentRootRejectsMigrationBeforeCreatingPublicDirectory(t *testing.T) {
	withPausedConfigurationTestDB(t)
	if _, err := database.GetDB().Exec(`UPDATE websites SET status='active' WHERE id=7;
		INSERT INTO site_migration_locks(domain,site_id,migration_site_id,direction,status)
		VALUES ('example.com',7,'migration_0000001','source','active')`); err != nil {
		t.Fatal(err)
	}
	webRoot := t.TempDir()
	result := executeSetDocumentRoot(&Task{Payload: &SetDocumentRootPayload{
		Site:               &models.Website{ID: 7, Domain: "example.com", SiteType: "php", WebRoot: webRoot},
		DocumentRootSubdir: DocumentRootPublic,
	}})
	if result.Success || !strings.Contains(result.Message, "迁移") {
		t.Fatalf("result=%+v", result)
	}
	if _, err := os.Stat(filepath.Join(webRoot, DocumentRootPublic)); !os.IsNotExist(err) {
		t.Fatalf("public directory was created before migration rejection: %v", err)
	}
}

func TestRemoveSSLRejectsActiveMigrationBeforeSideEffects(t *testing.T) {
	withPausedConfigurationTestDB(t)
	if _, err := database.GetDB().Exec(`UPDATE websites SET status='active' WHERE id=7;
		INSERT INTO site_migration_locks(domain,site_id,migration_site_id,direction,status)
		VALUES ('example.com',7,'migration_0000001','source','active')`); err != nil {
		t.Fatal(err)
	}
	result := executeRemoveSSL(&Task{Payload: &RemoveSSLPayload{Site: &models.Website{
		ID: 7, Domain: "example.com", SSLEnabled: true,
	}}})
	if result.Success || !strings.Contains(result.Message, "搬家") {
		t.Fatalf("result=%+v", result)
	}
}

func TestPausedSiteRejectsOnlyAffectedOpenLiteSpeedConfigurationTasks(t *testing.T) {
	withPausedConfigurationTestDB(t)
	site := &models.Website{ID: 7, Domain: "example.com", SiteType: "php"}
	tests := []struct {
		name string
		run  func() TaskResult
	}{
		{name: "access log", run: func() TaskResult {
			return executeSetAccessLogMode(&Task{Payload: &SetAccessLogModePayload{Site: site, Mode: "off"}})
		}},
		{name: "CDN real IP", run: func() TaskResult { return executeSetCDNRealIP(&Task{Payload: &SetCDNRealIPPayload{Site: site}}) }},
		{name: "document root", run: func() TaskResult { return executeSetDocumentRoot(&Task{Payload: &SetDocumentRootPayload{Site: site}}) }},
		{name: "enable SSL", run: func() TaskResult {
			return executeEnableSSL(&Task{Payload: &EnableSSLPayload{Site: site, Mode: "manual"}})
		}},
		{name: "remove SSL", run: func() TaskResult { return executeRemoveSSL(&Task{Payload: &RemoveSSLPayload{Site: site}}) }},
		{name: "domains", run: func() TaskResult {
			return executeUpdateDomains(&Task{Payload: &UpdateDomainsPayload{Site: site, NewDomain: site.Domain}})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := tc.run()
			if result.Success || !strings.Contains(result.Message, "网站已暂停") {
				t.Fatalf("result=%+v", result)
			}
		})
	}
}
