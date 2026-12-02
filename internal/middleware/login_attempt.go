package middleware

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/accountsecurity"
	"github.com/zangwp/OLS-WPanel/internal/executor"
)

type LoginAttemptTracker struct {
	DB               *sql.DB
	Audit            *accountsecurity.AuditService
	MaxAttempts      int
	AttemptWindow    time.Duration
	BanDurationHours int
	mu               sync.Mutex
	lastCleanup      time.Time
}

var loginAttemptAddPersistBan = executor.AddPersistBan

func NewLoginAttemptTracker(db *sql.DB, maxAttempts int, windowMinutes int, banHours int) *LoginAttemptTracker {
	return &LoginAttemptTracker{
		DB:               db,
		MaxAttempts:      maxAttempts,
		AttemptWindow:    time.Duration(windowMinutes) * time.Minute,
		BanDurationHours: banHours,
	}
}

func (t *LoginAttemptTracker) RecordAttempt(ip string, attemptType string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now := time.Now(); t.lastCleanup.IsZero() || now.Sub(t.lastCleanup) >= time.Minute {
		t.lastCleanup = now
		t.CleanupOldAttempts()
	}
	// Web authentication records the attempted username and browser itself.
	// Gateway failures and newly created bans must also survive counter cleanup.
	if attemptType == "basic_auth" && t.Audit != nil {
		if _, err := t.Audit.Record(context.Background(), accountsecurity.Event{Event: "login_failure", IP: ip}); err != nil {
			log.Printf("account security: gateway failure audit unavailable")
		}
	}

	_, err := t.DB.Exec(
		"INSERT INTO login_attempts (ip_address, attempt_type) VALUES (?, ?)",
		ip, attemptType,
	)

	if err != nil {
		return err
	}
	count, err := t.countRecent(ip)
	if err != nil {
		return err
	}
	if count >= t.MaxAttempts {
		return t.banIP(ip, attemptType)
	}
	return nil
}

// IsBanned gates access to the panel itself, so it deliberately excludes
// olswpanel-login bans: a failed WordPress login on a hosted site produces the
// exact same log signal whether it's an attacker or the admin mistyping their
// own password, unlike the other ban sources (SSH brute force, site-wide
// flood/404 scanning, the panel's own auth failures) which legitimate admin
// activity essentially never triggers. Locking an admin out of the panel for
// typos on a site they'd need the panel to go fix is a worse outcome than
// letting that one signal not also gate panel access; the hosted site itself
// is still protected by the olswpanel-login jail and nftables enforcement.
func (t *LoginAttemptTracker) IsBanned(ip string) (bool, error) {
	if t.MaxAttempts > 0 {
		// The login gateway needs both the attempt counter and the ban list.
		// Scan-only callers have no configured login threshold.
		if _, err := t.countRecent(ip); err != nil {
			return false, err
		}
	}
	var count int
	err := t.DB.QueryRow(
		`SELECT COUNT(*) FROM firewall_bans
		 WHERE ip_address = ?
		 AND source_jail != 'olswpanel-login'
		 AND unbanned_at IS NULL
		 AND (expires_at IS NULL OR expires_at > datetime('now'))`,
		ip,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (t *LoginAttemptTracker) countRecent(ip string) (int, error) {
	var count int
	cutoff := time.Now().UTC().Add(-t.AttemptWindow).Format("2006-01-02 15:04:05")
	err := t.DB.QueryRow(
		`SELECT COUNT(*) FROM login_attempts
		 WHERE ip_address = ? AND created_at > ?`,
		ip, cutoff,
	).Scan(&count)
	return count, err
}

func (t *LoginAttemptTracker) banIP(ip string, attemptType string) error {
	// Only a ban that actually gates panel access may replace this ban.
	// A WordPress-login-only ban is deliberately ignored by IsBanned.
	existing, err := t.IsBanned(ip)
	if err != nil {
		return err
	}
	if existing {
		return nil
	}

	reason := fmt.Sprintf("panel_%s: 连续%d次认证失败", attemptType, t.MaxAttempts)
	expiresAt := time.Now().UTC().Add(time.Duration(t.BanDurationHours) * time.Hour).Format("2006-01-02 15:04:05")

	_, err = t.DB.Exec(
		`INSERT INTO firewall_bans (ip_address, ban_level, reason, source_jail, expires_at, ban_count)
		 VALUES (?, 3, ?, 'panel', ?, 1)`,
		ip, reason, expiresAt,
	)
	if err != nil {
		return err
	}
	if t.Audit != nil {
		if _, err := t.Audit.Record(context.Background(), accountsecurity.Event{Event: "login_blocked", IP: ip}); err != nil {
			log.Printf("account security: panel ban audit unavailable")
		}
	}

	if err := loginAttemptAddPersistBan(ip); err != nil {
		log.Printf("登录防护 IP %s 已写入数据库，但持久封禁层应用失败，将等待同步重试: %v", ip, err)
	}
	return nil
}

func (t *LoginAttemptTracker) ClearAttempts(ip string) error {
	_, err := t.DB.Exec("DELETE FROM login_attempts WHERE ip_address = ?", ip)
	return err
}

func (t *LoginAttemptTracker) CleanupOldAttempts() {
	cutoff := time.Now().UTC().Add(-t.AttemptWindow).Format("2006-01-02 15:04:05")
	_, _ = t.DB.Exec("DELETE FROM login_attempts WHERE id IN (SELECT id FROM login_attempts WHERE created_at < ? ORDER BY id LIMIT 5000)", cutoff)
}
