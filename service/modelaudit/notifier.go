package modelaudit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/service"
)

type TestAlertResult struct {
	WebhookSent   bool     `json:"webhook_sent"`
	EmailSent     bool     `json:"email_sent"`
	AdminNotified int      `json:"admin_notified"`
	Warnings      []string `json:"warnings,omitempty"`
}

// SystemEmailStatus describes whether the host-wide System Settings email
// transport (SMTP or Resend) is configured and ready for outbound alerts/reports.
type SystemEmailStatus struct {
	Provider   string `json:"email_provider"`
	Configured bool   `json:"email_configured"`
	Sender     string `json:"email_sender"`
}

// GetSystemEmailStatus inspects global System Settings (SMTP or Resend) to
// determine whether email delivery is ready without exposing secret credentials.
func GetSystemEmailStatus() SystemEmailStatus {
	common.OptionMapRWMutex.RLock()
	provider := strings.ToLower(strings.TrimSpace(common.OptionMap["EmailProvider"]))
	resendKey := strings.TrimSpace(common.OptionMap["ResendApiKey"])
	resendFrom := strings.TrimSpace(common.OptionMap["ResendFrom"])
	common.OptionMapRWMutex.RUnlock()

	if provider == "" {
		provider = "smtp"
	}
	if provider == "resend" {
		return SystemEmailStatus{
			Provider:   "resend",
			Configured: common.ValidateResendConfiguration(resendKey, resendFrom) == nil,
			Sender:     resendFrom,
		}
	}
	smtpServer := strings.TrimSpace(common.SMTPServer)
	sender := strings.TrimSpace(common.SMTPFrom)
	if sender == "" {
		sender = strings.TrimSpace(common.SMTPAccount)
	}
	return SystemEmailStatus{
		Provider:   "smtp",
		Configured: smtpServer != "",
		Sender:     sender,
	}
}

const alertCooldownSeconds = 300

// shouldSuppressModelAuditAlert avoids duplicate alerts for the same event
// (retries) and repeated alerts of the same type for one subject within the
// cooldown window.
func shouldSuppressModelAuditAlert(ev *model.ModelAuditEvent, alertType string, now int64) bool {
	if model.DB == nil || ev == nil {
		return false
	}
	var existing int64
	if err := model.DB.Model(&model.ModelAuditAlert{}).Where("event_id = ?", ev.EventId).Count(&existing).Error; err == nil && existing > 0 {
		return true
	}
	cutoff := now - alertCooldownSeconds
	if err := model.DB.Model(&model.ModelAuditAlert{}).
		Where("alert_type = ? AND target_user_id = ? AND target_token_id = ? AND created_at >= ? AND status IN ?",
			alertType, ev.UserId, ev.TokenId, cutoff, []string{"open", "ack"}).
		Count(&existing).Error; err == nil && existing > 0 {
		return true
	}
	return false
}

// DispatchAlertsAndActions persists high-risk alerts, fires multi-channel webhook/SMTP notifications,
// and executes automated enforcement actions such as disable_token.
func DispatchAlertsAndActions(ev *model.ModelAuditEvent, hits []DryRunHit) {
	if ev == nil || len(hits) == 0 || model.DB == nil {
		return
	}
	now := time.Now().Unix()
	shouldDisableToken := false
	highestSev := "low"
	alertType := ""
	var summaries []string

	for _, hit := range hits {
		if hit.Action == "disable_token" {
			shouldDisableToken = true
		}
		if severityRank(hit.Severity) > severityRank(highestSev) {
			highestSev = hit.Severity
		}
		if hit.Action == "alert" || hit.Action == "disable_token" || hit.Severity == "high" || hit.Severity == "critical" {
			if alertType == "" {
				alertType = mapCategoryToAlertType(hit.Category)
			}
			summaries = append(summaries, fmt.Sprintf("[%s/%s] %s (%s)", hit.Stage, hit.Severity, hit.RuleName, MaskSensitiveText(hit.Matched)))
		}
	}

	if shouldDisableToken && ev.TokenId > 0 {
		disableTokenForAudit(ev.TokenId, ev.UserId, ev.EventId)
	}

	if alertType == "" {
		return
	}
	if shouldSuppressModelAuditAlert(ev, alertType, now) {
		return
	}
	alert := model.ModelAuditAlert{
		EventId:       ev.EventId,
		AlertType:     alertType,
		Severity:      highestSev,
		Status:        "open",
		TargetUserId:  ev.UserId,
		TargetTokenId: ev.TokenId,
		Summary:       strings.Join(summaries, "; "),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := model.DB.Create(&alert).Error; err != nil {
		common.SysError(common.LogText("failed to create model audit alert: %v", err))
		return
	}

	sendAlertNotifications(&alert, ev)
}

func disableTokenForAudit(tokenID, userID int, eventID string) {
	token, err := model.GetTokenById(tokenID)
	if err != nil || token == nil {
		return
	}
	if token.Status == common.TokenStatusDisabled {
		return
	}
	token.Status = common.TokenStatusDisabled
	if err := token.SelectUpdate(); err != nil {
		common.SysError(common.LogText("failed to auto-disable token #%d for audit event %s: %v", tokenID, eventID, err))
		return
	}
	_ = model.InvalidateUserTokensCache(userID)
	model.RecordAuditLog(nil, model.AuditLog{
		UserId:    userID,
		ActorRole: common.RoleRootUser,
		Category:  model.AuditCategorySecurity,
		Action:    "model_audit.auto_disable_token",
		Success:   true,
		Content:   fmt.Sprintf("Auto-disabled token #%d triggered by model audit event %s", tokenID, eventID),
	})
}

func sendAlertNotifications(alert *model.ModelAuditAlert, ev *model.ModelAuditEvent) {
	settings := model.GetModelAuditSettings()
	if severityRank(alert.Severity) < severityRank(settings.AlertMinSeverity) {
		return
	}

	title := fmt.Sprintf("[Model Audit %s] %s", strings.ToUpper(alert.Severity), alert.AlertType)
	body := fmt.Sprintf("Event: %s | User: %s (#%d) | Dept: %s | Token: #%d | Model: %s | Decision: %s | Summary: %s",
		ev.EventId, ev.Username, ev.UserId, ev.AuditDepartment, ev.TokenId, ev.ModelName, ev.SyncDecision, alert.Summary)

	notified := false
	if settings.AlertWebhookEnabled && strings.TrimSpace(settings.AlertWebhookURL) != "" {
		if err := dispatchAlertWebhook(settings, title, body, nil); err != nil {
			logger.LogError(nil, common.LogText("model audit %s alert failed: %v", settings.AlertWebhookType, err))
		} else {
			notified = true
		}
	}

	emailStatus := GetSystemEmailStatus()
	if settings.AlertEmailEnabled && strings.TrimSpace(settings.AlertEmailTo) != "" && emailStatus.Configured {
		if err := sendAlertEmails(settings.AlertEmailTo, title, body); err != nil {
			logger.LogError(nil, common.LogText("model audit email alert failed: %v", err))
		} else {
			notified = true
		}
	}

	if settings.AlertNotifyAdmins {
		sentCount, errs := dispatchAdminReuseNotifications(settings, emailStatus, title, body)
		for _, errMsg := range errs {
			logger.LogError(nil, common.LogText("model audit admin channel notify failed: %s", errMsg))
		}
		if sentCount > 0 {
			notified = true
		}
	}

	if notified && model.DB != nil {
		_ = model.DB.Model(alert).Update("notified_at", time.Now().Unix()).Error
	}
}

// SendTestAlertNotification delivers a synthetic alert across the configured webhook/email/admin channels.
func SendTestAlertNotification(cfg model.ModelAuditSettings) (TestAlertResult, error) {
	var res TestAlertResult
	hasChannel := (cfg.AlertWebhookEnabled && strings.TrimSpace(cfg.AlertWebhookURL) != "") ||
		(cfg.AlertEmailEnabled && strings.TrimSpace(cfg.AlertEmailTo) != "") ||
		cfg.AlertNotifyAdmins
	if !hasChannel {
		return res, errors.New("enable and configure at least one alert webhook, email target, or admin channel reuse")
	}

	title := "[Model Audit TEST] Outbound Alert Verification"
	body := fmt.Sprintf("Test alert triggered at %s (channel=%s, min_severity=%s).",
		time.Now().Format(time.RFC3339), cfg.AlertWebhookType, cfg.AlertMinSeverity)

	var errs []string
	if cfg.AlertWebhookEnabled && strings.TrimSpace(cfg.AlertWebhookURL) != "" {
		if err := dispatchAlertWebhook(cfg, title, body, nil); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		} else {
			res.WebhookSent = true
		}
	}
	emailStatus := GetSystemEmailStatus()
	if cfg.AlertEmailEnabled && strings.TrimSpace(cfg.AlertEmailTo) != "" {
		if !emailStatus.Configured {
			res.Warnings = append(res.Warnings, "system email service (SMTP or Resend) is not configured in System Settings")
		} else if err := sendAlertEmails(cfg.AlertEmailTo, title, body); err != nil {
			errs = append(errs, "email: "+err.Error())
		} else {
			res.EmailSent = true
		}
	}
	if cfg.AlertNotifyAdmins {
		sentCount, adminErrs := dispatchAdminReuseNotifications(cfg, emailStatus, title, body)
		res.AdminNotified = sentCount
		errs = append(errs, adminErrs...)
		if sentCount == 0 && len(adminErrs) == 0 {
			res.Warnings = append(res.Warnings, "no additional admin personal notification targets were dispatched (all unconfigured or deduplicated)")
		}
	}
	if !res.WebhookSent && !res.EmailSent && res.AdminNotified == 0 && len(errs) > 0 {
		return res, errors.New(strings.Join(errs, "; "))
	}
	res.Warnings = append(res.Warnings, errs...)
	return res, nil
}

// buildAdminNotificationPlan selects eligible admin users whose Personal Settings
// notification channel is configured and does not duplicate explicit alert targets.
type adminNotificationPlan struct {
	user        model.User
	userSetting dto.UserSetting
}

func buildAdminNotificationPlans(cfg model.ModelAuditSettings, emailConfigured bool) []adminNotificationPlan {
	if model.DB == nil {
		return nil
	}
	var users []model.User
	if err := model.DB.
		Select("id", "email", "role", "status", "setting").
		Where("status = ? AND role >= ?", common.UserStatusEnabled, common.RoleAdminUser).
		Find(&users).Error; err != nil {
		return nil
	}

	explicitEmails := make(map[string]struct{})
	if cfg.AlertEmailEnabled {
		if parsed, err := model.ParseModelAuditEmailList(cfg.AlertEmailTo); err == nil {
			for _, addr := range parsed {
				explicitEmails[strings.ToLower(addr)] = struct{}{}
			}
		}
	}
	explicitWebhook := ""
	if cfg.AlertWebhookEnabled {
		explicitWebhook = strings.TrimRight(strings.TrimSpace(cfg.AlertWebhookURL), "/")
	}

	var plans []adminNotificationPlan
	seenEmails := make(map[string]struct{})
	seenWebhooks := make(map[string]struct{})

	for _, user := range users {
		userSetting := user.GetSetting()
		notifyType := userSetting.NotifyType
		if notifyType == "" {
			notifyType = dto.NotifyTypeEmail
		}
		switch notifyType {
		case dto.NotifyTypeEmail:
			if !emailConfigured {
				continue
			}
			targetEmail := strings.TrimSpace(userSetting.NotificationEmail)
			if targetEmail == "" {
				targetEmail = strings.TrimSpace(user.Email)
			}
			if targetEmail == "" {
				continue
			}
			key := strings.ToLower(targetEmail)
			if _, dup := explicitEmails[key]; dup {
				continue
			}
			if _, dup := seenEmails[key]; dup {
				continue
			}
			seenEmails[key] = struct{}{}
		case dto.NotifyTypeWebhook:
			targetURL := strings.TrimRight(strings.TrimSpace(userSetting.WebhookUrl), "/")
			if targetURL == "" {
				continue
			}
			if explicitWebhook != "" && targetURL == explicitWebhook {
				continue
			}
			if _, dup := seenWebhooks[targetURL]; dup {
				continue
			}
			seenWebhooks[targetURL] = struct{}{}
		case dto.NotifyTypeBark:
			if strings.TrimSpace(userSetting.BarkUrl) == "" {
				continue
			}
		case dto.NotifyTypeGotify:
			if strings.TrimSpace(userSetting.GotifyUrl) == "" || strings.TrimSpace(userSetting.GotifyToken) == "" {
				continue
			}
		default:
			continue
		}
		plans = append(plans, adminNotificationPlan{user: user, userSetting: userSetting})
	}
	return plans
}

func dispatchAdminReuseNotifications(cfg model.ModelAuditSettings, emailStatus SystemEmailStatus, title, body string) (int, []string) {
	plans := buildAdminNotificationPlans(cfg, emailStatus.Configured)
	sentCount := 0
	var errs []string
	payload := dto.NewNotify("model_audit_alert", title, body, nil)
	for _, plan := range plans {
		if err := service.NotifyUser(plan.user.Id, plan.user.Email, plan.userSetting, payload); err != nil {
			errs = append(errs, fmt.Sprintf("admin #%d: %v", plan.user.Id, err))
			continue
		}
		sentCount++
	}
	return sentCount, errs
}

func sendAlertEmails(recipients, title, body string) error {
	parsed, err := model.ParseModelAuditEmailList(recipients)
	if err != nil {
		return err
	}
	var errs []string
	for _, addr := range parsed {
		if err := common.SendEmail(title, addr, body); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", addr, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func buildChannelWebhookRequest(channelType, rawURL, secret, title, body string, now time.Time) (string, []byte, error) {
	channelType = strings.ToLower(strings.TrimSpace(channelType))
	if channelType == "" {
		channelType = "webhook"
	}
	targetURL := strings.TrimSpace(rawURL)

	var payload any
	switch channelType {
	case "feishu":
		feishuPayload := map[string]any{
			"msg_type": "text",
			"content": map[string]string{
				"text": title + "\n" + body,
			},
		}
		if secret != "" {
			ts := strconv.FormatInt(now.Unix(), 10)
			feishuPayload["timestamp"] = ts
			feishuPayload["sign"] = computeLineBase64HMAC(ts+"\n"+secret, "")
		}
		payload = feishuPayload
	case "dingtalk":
		if secret != "" {
			ts := strconv.FormatInt(now.UnixMilli(), 10)
			sign := computeLineBase64HMAC(ts+"\n"+secret, secret)
			parsed, err := url.Parse(targetURL)
			if err != nil {
				return "", nil, err
			}
			q := parsed.Query()
			q.Set("timestamp", ts)
			q.Set("sign", sign)
			parsed.RawQuery = q.Encode()
			targetURL = parsed.String()
		}
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": title,
				"text":  fmt.Sprintf("### %s\n\n%s", title, body),
			},
		}
	case "wecom":
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": fmt.Sprintf("### %s\n%s", title, body),
			},
		}
	case "slack":
		payload = map[string]any{
			"text": fmt.Sprintf("*%s*\n%s", title, body),
		}
	default:
		return "", nil, nil
	}

	rawBytes, err := common.Marshal(payload)
	if err != nil {
		return "", nil, err
	}
	return targetURL, rawBytes, nil
}

func computeLineBase64HMAC(data, key string) string {
	// Feishu uses `stringToSign = timestamp + "\n" + secret` as HMAC-SHA256 key with empty payload;
	// DingTalk uses `secret` as key and `timestamp + "\n" + secret` as payload.
	var mac hash.Hash
	if key == "" {
		mac = hmac.New(sha256.New, []byte(data))
	} else {
		mac = hmac.New(sha256.New, []byte(key))
		_, _ = mac.Write([]byte(data))
	}
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func dispatchAlertWebhook(cfg model.ModelAuditSettings, title, body string, client *http.Client) error {
	channelType := strings.ToLower(strings.TrimSpace(cfg.AlertWebhookType))
	if channelType == "" || channelType == "webhook" {
		if client == nil {
			return service.SendWebhookNotify(cfg.AlertWebhookURL, cfg.AlertWebhookSecret, dto.Notify{
				Type:    "model_audit_alert",
				Title:   title,
				Content: body,
			})
		}
	}

	targetURL, payloadBytes, err := buildChannelWebhookRequest(channelType, cfg.AlertWebhookURL, cfg.AlertWebhookSecret, title, body, time.Now())
	if err != nil {
		return err
	}
	if payloadBytes == nil {
		targetURL = strings.TrimSpace(cfg.AlertWebhookURL)
		payloadBytes, err = common.Marshal(service.WebhookPayload{
			Type:      "model_audit_alert",
			Title:     title,
			Content:   body,
			Timestamp: time.Now().Unix(),
		})
		if err != nil {
			return err
		}
	}

	if client == nil {
		if err := service.ValidateSSRFProtectedFetchURL(targetURL); err != nil {
			return err
		}
		client = service.GetSSRFProtectedHTTPClient()
	}

	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if channelType == "webhook" && cfg.AlertWebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.AlertWebhookSecret))
		mac.Write(payloadBytes)
		req.Header.Set("X-Webhook-Signature", fmt.Sprintf("%x", mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func mapCategoryToAlertType(category string) string {
	switch category {
	case "permission":
		return "privilege_violation"
	case "anomaly":
		return "cost_spike"
	default:
		return "compliance_high"
	}
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
