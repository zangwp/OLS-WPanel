package database

import (
	"context"
	"database/sql"

	"github.com/zangwp/OLS-WPanel/internal/models"
)

// WebsiteColumns is the projection used by ScanWebsite.
const WebsiteColumns = `id, name, domain, COALESCE(aliases,''), alias_redirect_mode, status, system_user, web_root, document_root_subdir, log_dir,
	db_name, db_user, lsphp_socket_path, COALESCE(php_version,''), ols_vhost_config_path, site_type, ssl_enabled,
	COALESCE(ssl_cert_path,''), COALESCE(ssl_key_path,''), ssl_expires_at, ssl_last_error, ssl_cert_source, ssl_export_enabled, template_version, access_log_mode,
	litespeed_cache_enabled, litespeed_cache_ttl, litespeed_cache_key,
	monitoring_enabled, monitoring_interval, disable_wp_updates, disable_file_editing,
		xmlrpc_enabled, disable_application_passwords, wp_debug_enabled, wp_post_revisions, wp_memory_limit,
		file_lock_enabled, file_lock_mode, file_lock_apply_status,
		password_reset_mode,
		log_retention_days, cdn_realip_enabled, lsphp_max_children, expires_at, created_at, updated_at`

// ScanWebsite reads WebsiteColumns from a single row or a result set.
func ScanWebsite(scanner func(dest ...interface{}) error) (*models.Website, error) {
	var w models.Website
	var aliases, status string
	var sslEnabled, sslExportEnabled, lsCacheEnabled, monitoringEnabled int
	var monitoringInterval int
	var disableWPUpdates, disableFileEditing, xmlrpcEnabled, disableApplicationPasswords int
	var wpDebugEnabled int
	var wpPostRevisions int
	var wpMemoryLimit string
	var fileLockEnabled int
	var passwordResetMode string
	var logRetentionDays int
	var cdnRealIPEnabled int

	err := scanner(
		&w.ID, &w.Name, &w.Domain, &aliases, &w.AliasRedirectMode, &status, &w.SystemUser,
		&w.WebRoot, &w.DocumentRootSubdir, &w.LogDir, &w.DBName, &w.DBUser, &w.LSPHPSocketPath, &w.PHPVersion,
		&w.OLSVHostConfigPath, &w.SiteType, &sslEnabled, &w.SSLCertPath, &w.SSLKeyPath,
		&w.SSLExpiresAt, &w.SSLLastError, &w.SSLCertSource, &sslExportEnabled, &w.TemplateVersion, &w.AccessLogMode,
		&lsCacheEnabled, &w.LSCacheTTL, &w.LSCacheKey,
		&monitoringEnabled, &monitoringInterval, &disableWPUpdates, &disableFileEditing,
		&xmlrpcEnabled, &disableApplicationPasswords, &wpDebugEnabled, &wpPostRevisions, &wpMemoryLimit,
		&fileLockEnabled, &w.FileLockMode, &w.FileLockApplyStatus,
		&passwordResetMode,
		&logRetentionDays, &cdnRealIPEnabled, &w.LSPHPMaxChildren, &w.ExpiresAt,
		&w.CreatedAt, &w.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	w.Aliases = aliases
	w.Status = models.WebsiteStatus(status)
	w.SSLEnabled = sslEnabled == 1
	w.SSLExportEnabled = sslExportEnabled == 1
	w.LSCacheEnabled = lsCacheEnabled == 1
	w.MonitoringEnabled = monitoringEnabled == 1
	w.MonitoringInterval = monitoringInterval
	w.DisableWPUpdates = disableWPUpdates == 1
	w.DisableFileEditing = disableFileEditing == 1
	w.XMLRPCEnabled = xmlrpcEnabled == 1
	w.DisableApplicationPasswords = disableApplicationPasswords == 1
	w.WPDebugEnabled = wpDebugEnabled == 1
	w.WPPostRevisions = wpPostRevisions
	w.WPMemoryLimit = wpMemoryLimit
	w.FileLockEnabled = fileLockEnabled == 1
	w.PasswordResetMode = passwordResetMode
	w.LogRetentionDays = logRetentionDays
	w.CDNRealIPEnabled = cdnRealIPEnabled == 1
	return &w, nil
}

// WebsiteByID reads the persisted website settings for a specific site.
func WebsiteByID(ctx context.Context, db *sql.DB, id int) (*models.Website, error) {
	return ScanWebsite(db.QueryRowContext(ctx, "SELECT "+WebsiteColumns+" FROM websites WHERE id=?", id).Scan)
}
