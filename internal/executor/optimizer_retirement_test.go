package executor

import (
	"context"
	"testing"
)

func TestRetireMissingOptimizerRevokesAccessOnRetry(t *testing.T) {
	db, site, _ := prepareFileIntegrityRefreshTest(t)
	if _, err := db.Exec("UPDATE websites SET plugin_api_key='legacy',ssl_export_enabled=1 WHERE id=?", site.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if archive, err := RetireOptimizerOwned(context.Background(), nil, site); archive != "" || err != nil {
			t.Fatalf("archive=%q err=%v", archive, err)
		}
	}
	var revoked bool
	if err := db.QueryRow("SELECT plugin_api_key='' AND ssl_export_enabled=0 FROM websites WHERE id=?", site.ID).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("revoked=%v err=%v", revoked, err)
	}
}
