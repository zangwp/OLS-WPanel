package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sync"
)

// DefaultBackupDir is the fixed root used by file backups, remote sync, and history backfills.
// These paths use this constant rather than Panel.BackupDir; install.sh writes the same default.
const DefaultBackupDir = "/www/ols-wpanel/backups"

type PanelConfig struct {
	Version      string `json:"version"`
	Port         int    `json:"port"`
	TLSPort      int    `json:"tls_port"`
	TLSCertPath  string `json:"tls_cert_path"`
	TLSKeyPath   string `json:"tls_key_path"`
	RandomSuffix string `json:"random_suffix"`
	DataDir      string `json:"data_dir"`
	BackupDir    string `json:"backup_dir"`
	LogDir       string `json:"log_dir"`
	PublicIPv4   string `json:"public_ipv4,omitempty"`
}

// ConfiguredPublicIPv4 is supplied by the administrator for NAT or cloud mappings.
func ConfiguredPublicIPv4() string {
	if AppConfig == nil {
		return ""
	}
	return AppConfig.Panel.PublicIPv4
}

type SQLiteConfig struct {
	Path string `json:"path"`
}

type MariaDBConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Socket       string `json:"socket"`
	RootUser     string `json:"root_user"`
	RootPassword string `json:"root_password"`
}

type AdminConfig struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

type BasicAuthConfig struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

var basicAuthMu sync.RWMutex

func (c *Config) BasicAuthCredentials() BasicAuthConfig {
	basicAuthMu.RLock()
	defer basicAuthMu.RUnlock()
	return c.BasicAuth
}

func (c *Config) SetBasicAuthCredentials(credentials BasicAuthConfig) {
	basicAuthMu.Lock()
	defer basicAuthMu.Unlock()
	c.BasicAuth = credentials
}

type PathsConfig struct {
	WWWRoot            string `json:"www_root"`
	WWWLogs            string `json:"www_logs"`
	OLSRoot            string `json:"ols_root"`
	OLSMainConfig      string `json:"ols_main_config"`
	OLSManagedConfig   string `json:"ols_managed_config"`
	OLSBinary          string `json:"ols_binary"`
	LSPHPBinary        string `json:"lsphp_binary"`
	LSPHPCLI           string `json:"lsphp_cli"`
	OLSListenerCert    string `json:"ols_listener_cert"`
	OLSListenerKey     string `json:"ols_listener_key"`
	OLSVHostsAvailable string `json:"ols_vhosts_available"`
	OLSVHostsEnabled   string `json:"ols_vhosts_enabled"`
	LSPHPSocketDir     string `json:"lsphp_socket_dir"`
	Certificates       string `json:"certificates"`
	WordPressPackage   string `json:"wordpress_package"`
	CronFile           string `json:"cron_file"`
}

type SecurityConfig struct {
	BasicAuthEnabled     bool  `json:"basic_auth_enabled"`
	MaxLoginAttempts     int   `json:"max_login_attempts"`
	AttemptWindowMinutes int   `json:"attempt_window_minutes"`
	BanDurationHours     int   `json:"ban_duration_hours"`
	AutoWhitelistEnabled bool  `json:"auto_whitelist_enabled"`
	CorePorts            []int `json:"core_ports"`
}

type SystemdConfig struct {
	ServiceName string `json:"service_name"`
	ServicePath string `json:"service_path"`
	BinaryPath  string `json:"binary_path"`
}

type Config struct {
	Panel     PanelConfig     `json:"panel"`
	SQLite    SQLiteConfig    `json:"sqlite"`
	MariaDB   MariaDBConfig   `json:"mariadb"`
	Admin     AdminConfig     `json:"admin"`
	BasicAuth BasicAuthConfig `json:"basic_auth"`
	Paths     PathsConfig     `json:"paths"`
	Security  SecurityConfig  `json:"security"`
	Systemd   SystemdConfig   `json:"systemd"`
}

var AppConfig *Config

func MariaDBRootPassword() string {
	if AppConfig == nil {
		return ""
	}
	return AppConfig.MariaDB.RootPassword
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	cfg := &Config{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	AppConfig = cfg
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.Panel.PublicIPv4 != "" {
		ip, err := netip.ParseAddr(c.Panel.PublicIPv4)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			return fmt.Errorf("panel.public_ipv4 must be a public IPv4 address")
		}
	}
	if c.Panel.Port <= 0 || c.Panel.Port > 65535 {
		return fmt.Errorf("invalid panel port: %d", c.Panel.Port)
	}
	if c.Panel.RandomSuffix == "" {
		return fmt.Errorf("random_suffix must not be empty")
	}
	if c.SQLite.Path == "" {
		return fmt.Errorf("sqlite path must not be empty")
	}
	if c.MariaDB.RootPassword == "" {
		return fmt.Errorf("mariadb root password must not be empty")
	}
	if c.Admin.Username == "" || c.Admin.PasswordHash == "" {
		return fmt.Errorf("admin credentials incomplete")
	}
	if err := validateDistributionIdentity(c); err != nil {
		return err
	}
	return nil
}
