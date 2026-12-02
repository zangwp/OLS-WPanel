package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zangwp/OLS-WPanel/internal/database"
)

type WebhookConfig struct {
	Channel string
	URL     string
}

func GetWebhookConfig() *WebhookConfig {
	_, cfg, _ := accountSecurityChannelConfig(context.Background(), database.GetDB())
	return cfg
}

func webhookConfigured(cfg *WebhookConfig) bool {
	return cfg != nil && cfg.URL != ""
}

func isSafeWebhookURLContext(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("Webhook URL 格式不正确")
	}
	return checkPublicOutboundHost(ctx, u.Hostname())
}

func safeWebhookClient() *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: dialPublicOutboundAddress},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 || len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			original := via[0]
			if !strings.EqualFold(req.URL.Scheme, original.URL.Scheme) || !strings.EqualFold(req.URL.Host, original.URL.Host) ||
				req.URL.User != nil || req.Method != original.Method {
				return http.ErrUseLastResponse
			}
			req.Header.Del("Referer")
			return nil
		},
	}
}

func SendWebhook(subject, body string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return SendWebhookContext(ctx, subject, body)
}

func SendWebhookContext(ctx context.Context, subject, body string) error {
	cfg := GetWebhookConfig()
	return sendWebhookWithConfig(ctx, cfg, subject, body)
}

func sendWebhookWithConfig(ctx context.Context, cfg *WebhookConfig, subject, body string) error {
	if !webhookConfigured(cfg) {
		return fmt.Errorf("Webhook 未配置")
	}

	if err := isSafeWebhookURLContext(ctx, cfg.URL); err != nil {
		return fmt.Errorf("Webhook URL 不安全: %w", err)
	}

	client := safeWebhookClient()
	defer client.CloseIdleConnections()

	if cfg.Channel == "bark" {
		return sendBarkContext(ctx, client, cfg.URL, subject, body)
	}

	payload, err := buildPayload(cfg.Channel, subject, body)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(payload))
	if err != nil {
		return outboundRequestError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Webhook 请求失败: %w", outboundRequestError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Webhook 返回错误状态: %d", resp.StatusCode)
	}
	return nil
}

func sendBarkContext(ctx context.Context, client *http.Client, baseURL, title, body string) error {
	u, err := url.Parse(baseURL)
	if err != nil {
		return errors.New("Bark URL 格式错误")
	}
	u = u.JoinPath(url.PathEscape(title), url.PathEscape(body))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return outboundRequestError(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Bark 请求失败: %w", outboundRequestError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Bark 返回错误状态: %d", resp.StatusCode)
	}
	return nil
}

func buildPayload(channel, subject, body string) ([]byte, error) {
	content := subject
	if body != "" {
		content = subject + "\n" + body
	}

	var payload map[string]interface{}

	switch channel {
	case "wecom":
		payload = map[string]interface{}{
			"msgtype": "text",
			"text": map[string]string{
				"content": content,
			},
		}
	case "dingtalk":
		payload = map[string]interface{}{
			"msgtype": "text",
			"text": map[string]string{
				"content": content,
			},
		}
	case "feishu":
		payload = map[string]interface{}{
			"msg_type": "text",
			"content": map[string]string{
				"text": content,
			},
		}
	case "serverchan":
		payload = map[string]interface{}{
			"title": subject,
			"desp":  body,
		}
	case "custom":
		payload = map[string]interface{}{
			"title":   subject,
			"content": body,
			"time":    time.Now().Format("2006-01-02 15:04:05"),
		}
	default:
		return nil, errors.New("不支持的推送渠道")
	}

	return json.Marshal(payload)
}

func TestWebhook(channel, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return sendWebhookWithConfig(ctx, &WebhookConfig{Channel: channel, URL: url},
		getPanelTitle()+" — 测试消息", "如果您收到这条消息，说明 Webhook 配置正确。")
}
