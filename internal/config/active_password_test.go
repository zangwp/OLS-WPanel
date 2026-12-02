package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMariaDBPasswordUsesActiveConfig(t *testing.T) {
	original := AppConfig
	t.Cleanup(func() { AppConfig = original })
	AppConfig = nil
	if MariaDBRootPassword() != "" {
		t.Fatal("unexpected password without a loaded config")
	}
	cfg := Config{}
	cfg.Paths.CronFile = "/etc/cron.d/ols_wpanel_cron"
	cfg.Systemd = SystemdConfig{ServiceName: "ols-wpanel", ServicePath: "/etc/systemd/system/ols-wpanel.service", BinaryPath: "/usr/local/bin/ols-wpanel"}
	cfg.Panel.Port = 8443
	cfg.Panel.RandomSuffix = "entry"
	cfg.SQLite.Path = filepath.Join(t.TempDir(), "panel.db")
	cfg.Admin.Username = "admin"
	cfg.Admin.PasswordHash = "fixture"
	cfg.MariaDB.RootPassword = "custom-fixture"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "alternate.json")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if MariaDBRootPassword() != cfg.MariaDB.RootPassword {
		t.Fatal("configured credential was not used")
	}
}
