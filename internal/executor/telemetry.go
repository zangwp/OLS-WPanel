package executor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/database"
)

const defaultTelemetryURL = ""

type heartbeatPayload struct {
	AnonymousID string `json:"anonymous_id"`
	Version     string `json:"version"`
}

var telemetryVersion string
var telemetrySettingsChanged = make(chan struct{}, 1)

// StartTelemetry schedules optional statistics after explicit opt-in, then near
// 00:00 UTC daily. Reports contain only a stable pseudonymous ID (the first
// 16 SHA-256 bytes of machine-id) and the panel version.
func StartTelemetry(version string) {
	telemetryVersion = version

	if !isTelemetryEnabled() || getTelemetryURL() == "" {
		log.Println("[遥测] 未启用自定义统计服务，后台调度保持待命")
	}

	go func() {
		// Try immediately if enabled and no heartbeat has succeeded.
		if isFirstHeartbeat() {
			sendHeartbeat()
		}

		// Schedule the next UTC midnight with up to five minutes of jitter.
		now := time.Now().UTC()
		midnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
		jitter := telemetryMidnightJitter()
		waitDur := midnight.Sub(now) + jitter
		if waitDur < 0 {
			waitDur = 0
		}

		timer := time.NewTimer(waitDur)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				sendHeartbeat()
				timer.Reset(24 * time.Hour)
			case <-telemetrySettingsChanged:
				// The first explicit enable should take effect without a restart.
				// Later settings saves do not create extra daily heartbeats.
				if isFirstHeartbeat() {
					sendHeartbeat()
				}
			}
		}
	}()
}

func telemetryMidnightJitter() time.Duration {
	value, err := rand.Int(rand.Reader, big.NewInt(600))
	if err != nil {
		return 0
	}
	return time.Duration(value.Int64()-300) * time.Second
}

// NotifyTelemetrySettingsChanged wakes the telemetry scheduler after the
// administrator changes the opt-in or endpoint. The signal is coalesced.
func NotifyTelemetrySettingsChanged() {
	select {
	case telemetrySettingsChanged <- struct{}{}:
	default:
	}
}

// isFirstHeartbeat reports whether no heartbeat has succeeded yet.
func isFirstHeartbeat() bool {
	db := database.GetDB()
	if db == nil {
		return true
	}
	var val string
	err := db.QueryRow("SELECT svalue FROM security_settings WHERE skey = 'telemetry_first_sent'").Scan(&val)
	return err != nil || val == ""
}

func sendHeartbeat() {
	if !isTelemetryEnabled() {
		return
	}
	url := getTelemetryURL()
	if url == "" {
		return
	}
	heartbeatURL, err := telemetryHeartbeatURL(url)
	if err != nil {
		log.Printf("[遥测] 统计服务地址无效: %v", err)
		return
	}

	anonID := generateAnonymousID()
	if anonID == "" {
		return
	}

	payload := heartbeatPayload{AnonymousID: anonID, Version: telemetryVersion}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}

	client := newTelemetryHTTPClient()
	resp, err := client.Post(heartbeatURL, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("[遥测] 上报失败: %v", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[遥测] 上报返回非预期状态: %d", resp.StatusCode)
		return
	}

	// Record the first successful heartbeat without overwriting its timestamp.
	if err := recordFirstHeartbeatSent(time.Now()); err != nil {
		log.Printf("[遥测] 已上报但无法记录首次成功时间: %v", err)
	}

	log.Println("[遥测] 伪匿名心跳上报成功")
}

func recordFirstHeartbeatSent(sentAt time.Time) error {
	db := database.GetDB()
	if db == nil {
		return nil
	}
	_, err := db.Exec(`
		INSERT INTO security_settings (skey, svalue, description, updated_at)
		VALUES ('telemetry_first_sent', ?, '首次心跳上报时间', CURRENT_TIMESTAMP)
		ON CONFLICT(skey) DO UPDATE SET
			svalue=excluded.svalue,
			description=excluded.description,
			updated_at=CURRENT_TIMESTAMP
		WHERE security_settings.svalue = ''
	`, sentAt.UTC().Format(time.RFC3339))
	return err
}

func generateAnonymousID() string {
	data, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		data, err = os.ReadFile("/var/lib/dbus/machine-id")
		if err != nil {
			return ""
		}
	}
	hash := sha256.Sum256(data)
	return fmt.Sprintf("%x", hash[:16])
}

func getTelemetryURL() string {
	db := database.GetDB()
	if db == nil {
		return defaultTelemetryURL
	}
	var url string
	db.QueryRow("SELECT svalue FROM security_settings WHERE skey = 'telemetry_url'").Scan(&url)
	if url == "" {
		return defaultTelemetryURL
	}
	return url
}

func isTelemetryEnabled() bool {
	db := database.GetDB()
	if db == nil {
		return false
	}
	var val string
	db.QueryRow("SELECT svalue FROM security_settings WHERE skey = 'telemetry_enabled'").Scan(&val)
	return val == "true"
}

func newTelemetryHTTPClient() *http.Client {
	transport := &http.Transport{
		DialContext: dialPublicOutboundAddress,
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NormalizeTelemetryURL validates and canonicalizes an administrator-provided
// telemetry endpoint using the same address policy enforced by the dialer.
func NormalizeTelemetryURL(raw string) (string, error) {
	u, err := parseTelemetryURL(raw)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := checkPublicOutboundHost(ctx, u.Hostname()); err != nil {
		return "", err
	}
	u.Scheme = "https"
	return strings.TrimRight(u.String(), "/"), nil
}

func parseTelemetryURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil ||
		u.Fragment != "" || u.RawFragment != "" || u.RawQuery != "" || u.ForceQuery {
		return nil, fmt.Errorf("invalid telemetry endpoint")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("invalid telemetry endpoint")
	}
	if port := u.Port(); port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return nil, fmt.Errorf("invalid telemetry endpoint port")
		}
	}
	return u, nil
}

func telemetryHeartbeatURL(raw string) (string, error) {
	u, err := parseTelemetryURL(raw)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/heartbeat"
	return u.String(), nil
}
