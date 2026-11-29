package modelaudit

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/service"
)

// DispatchAlertsAndActions persists high-risk alerts, fires webhook/SMTP notifications,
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
			summaries = append(summaries, fmt.Sprintf("[%s/%s] %s (%s)", hit.Stage, hit.Severity, hit.RuleName, hit.Matched))
		}
	}

	if shouldDisableToken && ev.TokenId > 0 {
		disableTokenForAudit(ev.TokenId, ev.UserId, ev.EventId)
	}

	if alertType == "" {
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
	notified := false
	title := fmt.Sprintf("[Model Audit %s] %s", strings.ToUpper(alert.Severity), alert.AlertType)
	body := fmt.Sprintf("Event: %s | User: %s (#%d) | Token: #%d | Model: %s | Summary: %s",
		ev.EventId, ev.Username, ev.UserId, ev.TokenId, ev.ModelName, alert.Summary)

	if webhookURL := strings.TrimSpace(os.Getenv("MODEL_AUDIT_ALERT_WEBHOOK_URL")); webhookURL != "" {
		secret := strings.TrimSpace(os.Getenv("MODEL_AUDIT_ALERT_WEBHOOK_SECRET"))
		if err := service.SendWebhookNotify(webhookURL, secret, dto.Notify{
			Type:    "model_audit_alert",
			Title:   title,
			Content: body,
		}); err != nil {
			logger.LogError(nil, common.LogText("model audit webhook alert failed: %v", err))
		} else {
			notified = true
		}
	}

	if emailTo := strings.TrimSpace(os.Getenv("MODEL_AUDIT_ALERT_EMAIL")); emailTo != "" && common.SMTPServer != "" {
		if err := common.SendEmail(title, emailTo, body); err != nil {
			logger.LogError(nil, common.LogText("model audit email alert failed: %v", err))
		} else {
			notified = true
		}
	}

	if notified && model.DB != nil {
		_ = model.DB.Model(alert).Update("notified_at", time.Now().Unix()).Error
	}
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
