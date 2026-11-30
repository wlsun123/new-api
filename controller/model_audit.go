package controller

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/service/authz"
	"github.com/QuantumNous/new-api/service/modelaudit"
	"github.com/gin-gonic/gin"
)

// maxWordlistImportItems bounds a single import package. A package is parsed
// and written row by row in one request; unbounded input lets one caller block
// the API with thousands of entries.
const maxWordlistImportItems = 1000

func canReadModelAuditPayload(c *gin.Context) bool {
	return authz.Can(c.GetInt("id"), c.GetInt("role"), authz.ModelAuditPayloadRead)
}

// modelAuditDepartmentScope confines a non-root caller with an assigned
// AuditDepartment to rows from that department. An empty result means the
// caller may read across departments (root, or an admin without a department).
func modelAuditDepartmentScope(c *gin.Context) string {
	if c.GetInt("role") >= common.RoleRootUser {
		return ""
	}
	u, err := model.GetUserById(c.GetInt("id"), false)
	if err != nil || u == nil {
		return ""
	}
	return strings.TrimSpace(u.AuditDepartment)
}

func recordModelAuditAdminLog(c *gin.Context, category, action, content string) {
	entry := model.AuditLog{
		Category: category,
		Action:   action,
		Success:  true,
		Content:  content,
	}
	if c != nil {
		entry.UserId = c.GetInt("id")
		entry.Username = c.GetString("username")
		entry.ActorRole = c.GetInt("role")
	}
	model.RecordAuditLog(c, entry)
}

func reloadModelAuditEngine() {
	_ = modelaudit.DefaultEngine().Reload()
	modelaudit.DefaultEngine().PublishReload()
}

func enrichResolveInput(in *modelaudit.ResolveInput) {
	if in.UserID <= 0 {
		return
	}
	if in.BillingGroup != "" && in.AuditDepartment != "" && in.UserRole != 0 {
		return
	}
	u, err := model.GetUserById(in.UserID, false)
	if err != nil || u == nil {
		return
	}
	if in.UserRole == 0 {
		in.UserRole = u.Role
	}
	if in.BillingGroup == "" {
		in.BillingGroup = u.Group
	}
	if in.AuditDepartment == "" {
		in.AuditDepartment = u.AuditDepartment
	}
}

type modelAuditSettingsResponse struct {
	model.ModelAuditSettings
	EmailProvider   string `json:"email_provider"`
	EmailConfigured bool   `json:"email_configured"`
	EmailSender     string `json:"email_sender"`
}

func buildModelAuditSettingsResponse(s model.ModelAuditSettings) modelAuditSettingsResponse {
	status := modelaudit.GetSystemEmailStatus()
	return modelAuditSettingsResponse{
		ModelAuditSettings: s.SanitizedForAPI(),
		EmailProvider:      status.Provider,
		EmailConfigured:    status.Configured,
		EmailSender:        status.Sender,
	}
}

func GetModelAuditSettings(c *gin.Context) {
	common.ApiSuccess(c, buildModelAuditSettingsResponse(model.GetModelAuditSettings()))
}

type updateModelAuditSettingsRequest struct {
	GroupBindingMode        *string `json:"group_binding_mode"`
	EncryptStoredData       *bool   `json:"encrypt_stored_data"`
	AutoCleanupEnabled      *bool   `json:"auto_cleanup_enabled"`
	EventRetentionDays      *int    `json:"event_retention_days"`
	ArtifactTTLDays         *int    `json:"artifact_ttl_days"`
	AlertWebhookEnabled     *bool   `json:"alert_webhook_enabled"`
	AlertWebhookType        *string `json:"alert_webhook_type"`
	AlertWebhookURL         *string `json:"alert_webhook_url"`
	AlertWebhookSecret      *string `json:"alert_webhook_secret"`
	ClearAlertWebhookSecret bool    `json:"clear_alert_webhook_secret"`
	AlertMinSeverity        *string `json:"alert_min_severity"`
	AlertEmailEnabled       *bool   `json:"alert_email_enabled"`
	AlertEmailTo            *string `json:"alert_email_to"`
	AlertNotifyAdmins       *bool   `json:"alert_notify_admins"`
	ReportDigestEnabled     *bool   `json:"report_digest_enabled"`
	ReportDigestEmail       *string `json:"report_digest_email"`
	ReportDigestHours       *int    `json:"report_digest_hours"`
}

func UpdateModelAuditSettings(c *gin.Context) {
	var req updateModelAuditSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		common.ApiError(c, err)
		return
	}
	cur := model.GetModelAuditSettings()
	if req.GroupBindingMode != nil {
		cur.GroupBindingMode = *req.GroupBindingMode
	}
	if req.EncryptStoredData != nil {
		cur.EncryptStoredData = *req.EncryptStoredData
	}
	if req.AutoCleanupEnabled != nil {
		cur.AutoCleanupEnabled = *req.AutoCleanupEnabled
	}
	if req.EventRetentionDays != nil {
		cur.EventRetentionDays = *req.EventRetentionDays
	}
	if req.ArtifactTTLDays != nil {
		cur.ArtifactTTLDays = *req.ArtifactTTLDays
	}
	if req.AlertWebhookEnabled != nil {
		cur.AlertWebhookEnabled = *req.AlertWebhookEnabled
	}
	if req.AlertWebhookType != nil {
		cur.AlertWebhookType = *req.AlertWebhookType
	}
	if req.AlertWebhookURL != nil {
		cur.AlertWebhookURL = *req.AlertWebhookURL
	}
	if req.ClearAlertWebhookSecret {
		cur.AlertWebhookSecret = ""
	} else if req.AlertWebhookSecret != nil && strings.TrimSpace(*req.AlertWebhookSecret) != "" {
		cur.AlertWebhookSecret = strings.TrimSpace(*req.AlertWebhookSecret)
	}
	if req.AlertMinSeverity != nil {
		cur.AlertMinSeverity = *req.AlertMinSeverity
	}
	if req.AlertEmailEnabled != nil {
		cur.AlertEmailEnabled = *req.AlertEmailEnabled
	}
	if req.AlertEmailTo != nil {
		cur.AlertEmailTo = *req.AlertEmailTo
	}
	if req.AlertNotifyAdmins != nil {
		cur.AlertNotifyAdmins = *req.AlertNotifyAdmins
	}
	if req.ReportDigestEnabled != nil {
		cur.ReportDigestEnabled = *req.ReportDigestEnabled
	}
	if req.ReportDigestEmail != nil {
		cur.ReportDigestEmail = *req.ReportDigestEmail
	}
	if req.ReportDigestHours != nil {
		cur.ReportDigestHours = *req.ReportDigestHours
	}
	if cur.AlertWebhookEnabled && strings.TrimSpace(cur.AlertWebhookURL) != "" {
		if err := service.ValidateSSRFProtectedFetchURL(strings.TrimSpace(cur.AlertWebhookURL)); err != nil {
			common.ApiError(c, err)
			return
		}
	}
	saved, err := model.SaveModelAuditSettings(cur)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.settings_update",
		fmt.Sprintf("Updated model audit settings (group_binding_mode=%s, encrypt=%v, retention_days=%d, artifact_ttl_days=%d)",
			saved.GroupBindingMode, saved.EncryptStoredData, saved.EventRetentionDays, saved.ArtifactTTLDays))
	common.ApiSuccess(c, buildModelAuditSettingsResponse(saved))
}

func TestModelAuditAlertOutbound(c *gin.Context) {
	var req struct {
		AlertWebhookEnabled *bool   `json:"alert_webhook_enabled"`
		AlertWebhookType    *string `json:"alert_webhook_type"`
		AlertWebhookURL     *string `json:"alert_webhook_url"`
		AlertWebhookSecret  *string `json:"alert_webhook_secret"`
		AlertEmailEnabled   *bool   `json:"alert_email_enabled"`
		AlertEmailTo        *string `json:"alert_email_to"`
		AlertNotifyAdmins   *bool   `json:"alert_notify_admins"`
	}
	_ = c.ShouldBindJSON(&req)
	cfg := model.GetModelAuditSettings()
	if req.AlertWebhookEnabled != nil {
		cfg.AlertWebhookEnabled = *req.AlertWebhookEnabled
	}
	if req.AlertWebhookType != nil {
		cfg.AlertWebhookType = *req.AlertWebhookType
	}
	if req.AlertWebhookURL != nil {
		cfg.AlertWebhookURL = *req.AlertWebhookURL
	}
	if req.AlertWebhookSecret != nil && strings.TrimSpace(*req.AlertWebhookSecret) != "" {
		cfg.AlertWebhookSecret = strings.TrimSpace(*req.AlertWebhookSecret)
	}
	if req.AlertEmailEnabled != nil {
		cfg.AlertEmailEnabled = *req.AlertEmailEnabled
	}
	if req.AlertEmailTo != nil {
		cfg.AlertEmailTo = *req.AlertEmailTo
	}
	if req.AlertNotifyAdmins != nil {
		cfg.AlertNotifyAdmins = *req.AlertNotifyAdmins
	}
	result, err := modelaudit.SendTestAlertNotification(cfg)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.alert_test",
		fmt.Sprintf("Triggered test alert outbound (webhook=%v, email=%v, admins=%d)", result.WebhookSent, result.EmailSent, result.AdminNotified))
	common.ApiSuccess(c, result)
}

func TriggerModelAuditCleanup(c *gin.Context) {
	removedArtifacts, removedEvents, err := modelaudit.RunTTLCleanupDetailed(c.Request.Context(), time.Now().Unix())
	if err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.manual_cleanup",
		fmt.Sprintf("Executed manual TTL cleanup (removed_artifacts=%d, removed_events=%d)", removedArtifacts, removedEvents))
	common.ApiSuccess(c, gin.H{
		"removed_artifacts": removedArtifacts,
		"removed_events":    removedEvents,
	})
}

func GetModelAuditPolicies(c *gin.Context) {
	policies, err := model.ListModelAuditPolicies()
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, policies)
}

func CreateModelAuditPolicy(c *gin.Context) {
	var p model.ModelAuditPolicy
	if err := c.ShouldBindJSON(&p); err != nil {
		common.ApiError(c, err)
		return
	}
	if err := model.CreateModelAuditPolicy(&p); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.policy_create",
		fmt.Sprintf("Created model audit policy %s (target=%s:%s, bypass_all=%v, audit_only=%v)", p.Name, p.TargetType, p.TargetId, p.BypassAll, p.AuditOnly))
	common.ApiSuccess(c, p)
}

func UpdateModelAuditPolicy(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid policy id"))
		return
	}
	var p model.ModelAuditPolicy
	if err := c.ShouldBindJSON(&p); err != nil {
		common.ApiError(c, err)
		return
	}
	p.Id = id
	if err := model.UpdateModelAuditPolicy(&p); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.policy_update",
		fmt.Sprintf("Updated model audit policy %s (id=%d, bypass_all=%v, audit_only=%v)", p.Name, p.Id, p.BypassAll, p.AuditOnly))
	common.ApiSuccess(c, p)
}

func DeleteModelAuditPolicy(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid policy id"))
		return
	}
	if err := model.DeleteModelAuditPolicy(id); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.policy_delete",
		fmt.Sprintf("Deleted model audit policy id=%d", id))
	common.ApiSuccess(c, gin.H{"id": id})
}

func GetModelAuditRules(c *gin.Context) {
	policyID, _ := strconv.Atoi(c.Query("policy_id"))
	rules, err := model.ListModelAuditRules(policyID)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	for i := range rules {
		rules[i].ConfigJson = modelaudit.RedactRuleConfigJSON(rules[i].ConfigJson)
	}
	common.ApiSuccess(c, rules)
}

func CreateModelAuditRule(c *gin.Context) {
	var r model.ModelAuditRule
	if err := c.ShouldBindJSON(&r); err != nil {
		common.ApiError(c, err)
		return
	}
	if err := model.CreateModelAuditRule(&r); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.rule_create",
		fmt.Sprintf("Created model audit rule %s (id=%d, policy_id=%d, stage=%s, action=%s)", r.Name, r.Id, r.PolicyId, r.Stage, r.Action))
	common.ApiSuccess(c, r)
}

func UpdateModelAuditRule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid rule id"))
		return
	}
	var r model.ModelAuditRule
	if err := c.ShouldBindJSON(&r); err != nil {
		common.ApiError(c, err)
		return
	}
	r.Id = id
	existing, err := model.GetModelAuditRuleByID(id)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	r.ConfigJson = modelaudit.MergeRuleConfigSecrets(r.ConfigJson, existing.ConfigJson)
	if err := model.UpdateModelAuditRule(&r); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.rule_update",
		fmt.Sprintf("Updated model audit rule %s (id=%d, policy_id=%d, stage=%s, action=%s)", r.Name, r.Id, r.PolicyId, r.Stage, r.Action))
	r.ConfigJson = modelaudit.RedactRuleConfigJSON(r.ConfigJson)
	common.ApiSuccess(c, r)
}

func DeleteModelAuditRule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid rule id"))
		return
	}
	if err := model.DeleteModelAuditRule(id); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.rule_delete",
		fmt.Sprintf("Deleted model audit rule id=%d", id))
	common.ApiSuccess(c, gin.H{"id": id})
}

func GetModelAuditWordlists(c *gin.Context) {
	lists, err := model.ListModelAuditWordlists()
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, lists)
}

func CreateModelAuditWordlist(c *gin.Context) {
	var w model.ModelAuditWordlist
	if err := c.ShouldBindJSON(&w); err != nil {
		common.ApiError(c, err)
		return
	}
	if err := model.CreateModelAuditWordlist(&w); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.wordlist_create",
		fmt.Sprintf("Created model audit wordlist %s (id=%d, category=%s)", w.Name, w.Id, w.Category))
	common.ApiSuccess(c, w)
}

func UpdateModelAuditWordlist(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid wordlist id"))
		return
	}
	var w model.ModelAuditWordlist
	if err := c.ShouldBindJSON(&w); err != nil {
		common.ApiError(c, err)
		return
	}
	w.Id = id
	if err := model.UpdateModelAuditWordlist(&w); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.wordlist_update",
		fmt.Sprintf("Updated model audit wordlist %s (id=%d, version=%d)", w.Name, w.Id, w.Version))
	common.ApiSuccess(c, w)
}

func DeleteModelAuditWordlist(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid wordlist id"))
		return
	}
	if err := model.DeleteModelAuditWordlist(id); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.wordlist_delete",
		fmt.Sprintf("Deleted model audit wordlist id=%d", id))
	common.ApiSuccess(c, gin.H{"id": id})
}

// GetEffectiveModelAuditPolicy inspects the merged 5-tier policy for a given user/token.
func GetEffectiveModelAuditPolicy(c *gin.Context) {
	userID, _ := strconv.Atoi(c.Query("user_id"))
	userRole, _ := strconv.Atoi(c.Query("user_role"))
	tokenID, _ := strconv.Atoi(c.Query("token_id"))
	channelID, _ := strconv.Atoi(c.Query("channel_id"))
	in := modelaudit.ResolveInput{
		UserID:          userID,
		UserRole:        userRole,
		BillingGroup:    c.Query("billing_group"),
		AuditDepartment: c.Query("audit_department"),
		TokenID:         tokenID,
		ModelName:       c.Query("model"),
		ChannelID:       channelID,
	}
	enrichResolveInput(&in)
	eff := modelaudit.DefaultEngine().ResolveEffectivePolicy(in)
	common.ApiSuccess(c, eff)
}

func DryRunModelAudit(c *gin.Context) {
	var in modelaudit.DryRunInput
	if err := c.ShouldBindJSON(&in); err != nil {
		common.ApiError(c, err)
		return
	}
	enrichResolveInput(&in.Subject)
	res := modelaudit.DefaultEngine().DryRun(in)
	common.ApiSuccess(c, res)
}

func GetModelAuditOverview(c *gin.Context) {
	hours, _ := strconv.Atoi(c.Query("hours"))
	if hours <= 0 {
		hours = 24
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
	overview, err := model.GetModelAuditOverview(since)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, gin.H{
		"overview":  overview,
		"breakdown": model.GetModelAuditOverviewBreakdown(since),
		"queue":     modelaudit.DefaultAsyncQueue().Stats(),
		"health":    modelaudit.BuildSystemHealth(),
	})
}

func GetModelAuditPrometheusMetrics(c *gin.Context) {
	c.Header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	c.String(http.StatusOK, modelaudit.RenderPrometheusText())
}

func GetModelAuditEvents(c *gin.Context) {
	page, _ := strconv.Atoi(c.Query("p"))
	pageSize, _ := strconv.Atoi(c.Query("page_size"))
	userID, _ := strconv.Atoi(c.Query("user_id"))
	tokenID, _ := strconv.Atoi(c.Query("token_id"))
	startTime, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTime, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	items, total, err := model.ListModelAuditEvents(model.ModelAuditEventFilter{
		UserId:          userID,
		TokenId:         tokenID,
		ModelName:       c.Query("model"),
		SyncDecision:    c.Query("sync_decision"),
		RiskLevel:       c.Query("risk_level"),
		AuditDepartment: modelAuditDepartmentScope(c),
		StartTime:       startTime,
		EndTime:         endTime,
	}, page, pageSize)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if !canReadModelAuditPayload(c) {
		for i := range items {
			modelaudit.MaskModelAuditEvent(&items[i])
		}
	}
	common.ApiSuccess(c, gin.H{
		"items": items,
		"total": total,
	})
}

func GetModelAuditEventPayload(c *gin.Context) {
	eventID := c.Param("id")
	ev, err := model.GetModelAuditEventByID(eventID)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	var payload any
	if ev.PayloadEnc != "" {
		raw, decErr := modelaudit.DecryptPayloadString(ev.PayloadEnc)
		if decErr != nil {
			common.ApiError(c, decErr)
			return
		}
		var parsed map[string]any
		if common.Unmarshal(raw, &parsed) == nil {
			payload = parsed
		} else {
			payload = string(raw)
		}
	}
	artifacts, _ := model.ListModelAuditEventArtifacts(eventID)
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.payload_read",
		fmt.Sprintf("Decrypted payload for model audit event %s (target_user=%d)", eventID, ev.UserId))
	common.ApiSuccess(c, gin.H{
		"event":     ev,
		"payload":   payload,
		"artifacts": artifacts,
	})
}

func DownloadModelAuditArtifact(c *gin.Context) {
	artifactID := c.Param("id")
	art, blob, err := model.GetModelAuditArtifactAndBlob(artifactID)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	store := modelaudit.GetArtifactStore()
	// Presigning only works for plaintext objects: a presigned URL would hand
	// out raw ciphertext for encrypted blobs and bypass payload authorization.
	if c.Query("presign") == "1" && strings.HasSuffix(blob.ObjectKey, ".raw") {
		if ps, ok := store.(modelaudit.PresignCapableStore); ok {
			presignedURL, signErr := ps.PresignGetURL(c.Request.Context(), blob.ObjectKey, 5*time.Minute)
			if signErr != nil {
				common.ApiError(c, signErr)
				return
			}
			recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.artifact_presign",
				fmt.Sprintf("Issued presigned URL for artifact %s (event=%s)", artifactID, art.EventId))
			common.ApiSuccess(c, gin.H{"url": presignedURL})
			return
		}
	}
	data, err := store.Get(c.Request.Context(), blob.ObjectKey)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.artifact_read",
		fmt.Sprintf("Downloaded model audit artifact %s (event=%s, sha256=%s)", artifactID, art.EventId, art.Sha256))
	contentType := art.MimeType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	c.Header("Content-Type", contentType)
	c.Header("Accept-Ranges", "bytes")
	safeName := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(filepath.Base(art.Filename))
	if safeName == "" || safeName == "." {
		safeName = artifactID
	}
	disposition := "inline"
	if c.Query("download") == "1" {
		disposition = "attachment"
	}
	c.Header("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disposition, safeName))
	modTime := time.Unix(art.CreatedAt, 0)
	if art.CreatedAt <= 0 {
		modTime = time.Now()
	}
	http.ServeContent(c.Writer, c.Request, safeName, modTime, bytes.NewReader(data))
}

func GetModelAuditDataLookup(c *gin.Context) {
	page, _ := strconv.Atoi(c.Query("p"))
	pageSize, _ := strconv.Atoi(c.Query("page_size"))
	userID, _ := strconv.Atoi(c.Query("user_id"))
	startTime, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTime, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	items, total, err := model.SearchModelAuditDataLookup(model.ModelAuditDataLookupFilter{
		DataType:        c.Query("data_type"),
		Direction:       c.Query("direction"),
		Keyword:         c.Query("keyword"),
		UserId:          userID,
		AuditDepartment: firstNonEmpty(modelAuditDepartmentScope(c), c.Query("audit_department")),
		ModelName:       c.Query("model"),
		SyncDecision:    c.Query("sync_decision"),
		StartTime:       startTime,
		EndTime:         endTime,
	}, page, pageSize)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if !canReadModelAuditPayload(c) {
		for i := range items {
			modelaudit.MaskModelAuditDataLookupItem(&items[i])
		}
	}
	common.ApiSuccess(c, gin.H{
		"items": items,
		"total": total,
	})
}

func GetModelAuditAlerts(c *gin.Context) {
	page, _ := strconv.Atoi(c.Query("p"))
	pageSize, _ := strconv.Atoi(c.Query("page_size"))
	items, total, err := model.ListModelAuditAlerts(c.Query("status"), page, pageSize)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	common.ApiSuccess(c, gin.H{
		"items": items,
		"total": total,
	})
}

func UpdateModelAuditAlert(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid alert id"))
		return
	}
	var req struct {
		Status     string `json:"status"`
		ReviewNote string `json:"review_note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.ApiError(c, err)
		return
	}
	if err := model.UpdateModelAuditAlertStatus(id, req.Status, req.ReviewNote, c.GetInt("id")); err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.alert_update",
		fmt.Sprintf("Updated model audit alert #%d to status=%s", id, req.Status))
	common.ApiSuccess(c, gin.H{"id": id, "status": req.Status})
}

func GetModelAuditPresets(c *gin.Context) {
	common.ApiSuccess(c, modelaudit.ListPresets())
}

func ApplyModelAuditPreset(c *gin.Context) {
	key := c.Param("key")
	policy, err := modelaudit.ApplyPreset(key)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.preset_apply",
		fmt.Sprintf("Applied model audit compliance preset %s (policy_id=%d)", key, policy.Id))
	common.ApiSuccess(c, policy)
}

func ExportModelAuditReport(c *gin.Context) {
	var req struct {
		Hours  int    `json:"hours"`
		Format string `json:"format"`
	}
	_ = c.ShouldBindJSON(&req)
	stamp := time.Now().Format("20060102-150405")
	if strings.EqualFold(strings.TrimSpace(req.Format), "pdf") {
		pdfBytes, err := modelaudit.BuildComplianceReportPDF(req.Hours)
		if err != nil {
			common.ApiError(c, err)
			return
		}
		recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.report_export",
			fmt.Sprintf("Exported PDF model audit compliance report (hours=%d)", req.Hours))
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="model-audit-report-%s.pdf"`, stamp))
		c.Data(http.StatusOK, "application/pdf", pdfBytes)
		return
	}
	reportHTML, err := modelaudit.BuildComplianceReportHTML(req.Hours)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.report_export",
		fmt.Sprintf("Exported HTML model audit compliance report (hours=%d)", req.Hours))
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="model-audit-report-%s.html"`, stamp))
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(reportHTML))
}

func ActionModelAuditAlert(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiError(c, errors.New("invalid alert id"))
		return
	}
	var req struct {
		Action string `json:"action"`
		Note   string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.ApiError(c, err)
		return
	}
	var alert model.ModelAuditAlert
	if err := model.DB.First(&alert, id).Error; err != nil {
		common.ApiError(c, err)
		return
	}
	reviewerID := c.GetInt("id")
	action := strings.TrimSpace(req.Action)

	switch action {
	case "freeze_token":
		if alert.TargetTokenId <= 0 {
			common.ApiError(c, errors.New("alert has no target token"))
			return
		}
		token, tErr := model.GetTokenById(alert.TargetTokenId)
		if tErr != nil || token == nil {
			common.ApiError(c, errors.New("target token not found"))
			return
		}
		token.Status = common.TokenStatusDisabled
		if err := token.SelectUpdate(); err != nil {
			common.ApiError(c, err)
			return
		}
		_ = model.InvalidateUserTokensCache(token.UserId)
		_ = model.UpdateModelAuditAlertStatus(id, "resolved", firstNonEmpty(req.Note, "Token disabled via alert workbench"), reviewerID)
		recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.alert_freeze_token",
			fmt.Sprintf("Disabled token #%d from alert #%d", alert.TargetTokenId, id))
		common.ApiSuccess(c, gin.H{"id": id, "action": action, "status": "resolved"})

	case "revoke_exemptions":
		if !authz.Can(c.GetInt("id"), c.GetInt("role"), authz.ModelAuditWrite) {
			common.ApiError(c, errors.New("model_audit write permission is required to revoke exemptions"))
			return
		}
		policies, _ := model.ListModelAuditPolicies()
		revoked := 0
		for _, p := range policies {
			if !p.Enabled || (!p.BypassAll && !p.AuditOnly) {
				continue
			}
			matchUser := p.TargetType == model.ModelAuditTargetUser && alert.TargetUserId > 0 && p.TargetId == strconv.Itoa(alert.TargetUserId)
			matchToken := p.TargetType == model.ModelAuditTargetToken && alert.TargetTokenId > 0 && p.TargetId == strconv.Itoa(alert.TargetTokenId)
			if matchUser || matchToken {
				p.Enabled = false
				if uErr := model.UpdateModelAuditPolicy(&p); uErr == nil {
					revoked++
				}
			}
		}
		reloadModelAuditEngine()
		_ = model.UpdateModelAuditAlertStatus(id, "resolved", firstNonEmpty(req.Note, fmt.Sprintf("Revoked %d active exemptions", revoked)), reviewerID)
		recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.alert_revoke_exemptions",
			fmt.Sprintf("Revoked %d exemptions for user=%d token=%d from alert #%d", revoked, alert.TargetUserId, alert.TargetTokenId, id))
		common.ApiSuccess(c, gin.H{"id": id, "action": action, "revoked": revoked, "status": "resolved"})

	case "rate_limit":
		if !authz.Can(c.GetInt("id"), c.GetInt("role"), authz.ModelAuditWrite) {
			common.ApiError(c, errors.New("model_audit write permission is required to create a temporary rate limit"))
			return
		}
		targetType := model.ModelAuditTargetUser
		targetID := strconv.Itoa(alert.TargetUserId)
		if alert.TargetTokenId > 0 {
			targetType = model.ModelAuditTargetToken
			targetID = strconv.Itoa(alert.TargetTokenId)
		}
		if targetID == "0" {
			common.ApiError(c, errors.New("alert has no target subject"))
			return
		}
		bTrue := true
		bFalse := false
		pol := &model.ModelAuditPolicy{
			Name:                 fmt.Sprintf("Temp Rate Limit (Alert #%d)", id),
			Description:          "Temporary 1-hour burst cap triggered from alert workbench",
			Enabled:              true,
			Priority:             5,
			TargetType:           targetType,
			TargetId:             targetID,
			ExpiresAt:            time.Now().Add(time.Hour).Unix(),
			BehaviorEnabled:      &bTrue,
			SyncInputEnabled:     &bFalse,
			PayloadRetentionMode: model.ModelAuditRetentionSummaryOnly,
			CaptureMode:          model.ModelAuditCaptureRuleMatched,
			FailMode:             model.ModelAuditFailOpen,
			SampleRate:           1,
		}
		if err := model.CreateModelAuditPolicy(pol); err != nil {
			common.ApiError(c, err)
			return
		}
		rule := &model.ModelAuditRule{
			PolicyId:     pol.Id,
			Name:         fmt.Sprintf("Alert #%d 1h Burst Cap", id),
			Enabled:      true,
			Priority:     100,
			Stage:        "behavior",
			Category:     "anomaly",
			DetectorType: "redis_window",
			ConfigJson:   `{"window_seconds":60,"max_requests":20}`,
			Action:       "block",
			Severity:     "high",
		}
		if err := model.CreateModelAuditRule(rule); err != nil {
			common.ApiError(c, err)
			return
		}
		reloadModelAuditEngine()
		_ = model.UpdateModelAuditAlertStatus(id, "ack", firstNonEmpty(req.Note, "Applied 1h temporary rate limit"), reviewerID)
		recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.alert_rate_limit",
			fmt.Sprintf("Applied 1h temporary rate limit policy #%d from alert #%d", pol.Id, id))
		common.ApiSuccess(c, gin.H{"id": id, "action": action, "policy_id": pol.Id, "status": "ack"})

	case "whitelist_false_positive":
		if !canReadModelAuditPayload(c) {
			common.ApiError(c, errors.New("payload_read permission is required to whitelist matched terms"))
			return
		}
		if !authz.Can(c.GetInt("id"), c.GetInt("role"), authz.ModelAuditWrite) {
			common.ApiError(c, errors.New("model_audit write permission is required to modify the false-positive whitelist"))
			return
		}
		ev, evErr := model.GetModelAuditEventByID(alert.EventId)
		var terms []string
		// HitRulesJson is masked at rest; raw matched terms live only inside the
		// encrypted payload so that whitelisting cannot leak plaintext via the API.
		if evErr == nil && ev != nil && ev.PayloadEnc != "" {
			if raw, decErr := modelaudit.DecryptPayloadString(ev.PayloadEnc); decErr == nil {
				var payload struct {
					Hits []modelaudit.DryRunHit `json:"hits"`
				}
				if common.Unmarshal(raw, &payload) == nil {
					for _, h := range payload.Hits {
						if m := strings.TrimSpace(h.Matched); m != "" && !slices.Contains(terms, m) {
							terms = append(terms, m)
						}
					}
				}
			}
		}
		if len(terms) == 0 {
			common.ApiError(c, errors.New("raw matched terms are unavailable; enable sanitized or encrypted_raw payload retention for the policy and retry"))
			return
		}
		const wlName = "preset.false_positive_whitelist"
		var wl model.ModelAuditWordlist
		if err := model.DB.Where("name = ?", wlName).First(&wl).Error; err == nil {
			existing := strings.Split(wl.EntriesText, "\n")
			for _, t := range terms {
				if !slices.Contains(existing, t) {
					existing = append(existing, t)
				}
			}
			wl.Category = "whitelist"
			wl.MatchMode = "exact"
			wl.EntriesText = strings.TrimSpace(strings.Join(existing, "\n"))
			_ = model.UpdateModelAuditWordlist(&wl)
		} else {
			wl = model.ModelAuditWordlist{
				Name:        wlName,
				Category:    "whitelist",
				MatchMode:   "exact",
				EntriesText: strings.Join(terms, "\n"),
			}
			_ = model.CreateModelAuditWordlist(&wl)
		}
		reloadModelAuditEngine()
		_ = model.UpdateModelAuditAlertStatus(id, "false_positive", firstNonEmpty(req.Note, "Added matched terms to false-positive whitelist"), reviewerID)
		recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.alert_whitelist_fp",
			fmt.Sprintf("Marked alert #%d false_positive and whitelisted %d terms", id, len(terms)))
		common.ApiSuccess(c, gin.H{"id": id, "action": action, "whitelisted": terms, "status": "false_positive"})

	default:
		common.ApiError(c, errors.New("unsupported alert action"))
	}
}

func ExportModelAuditWordlists(c *gin.Context) {
	items, err := model.ListModelAuditWordlists()
	if err != nil {
		common.ApiError(c, err)
		return
	}
	raw, err := common.Marshal(items)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	sum := sha256.Sum256(raw)
	sig := hex.EncodeToString(sum[:])
	c.Header("X-Model-Audit-Checksum", sig)
	// The keyed signature is what import verifies. The checksum remains for
	// operators who merely want to detect transport corruption.
	if signature, sigErr := modelaudit.WordlistPackageSignature(raw); sigErr == nil {
		c.Header("X-Model-Audit-Signature", signature)
	}
	c.Header("Content-Disposition", `attachment; filename="model-audit-wordlists.json"`)
	c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
}

func ImportModelAuditWordlists(c *gin.Context) {
	var req struct {
		Wordlists []model.ModelAuditWordlist `json:"wordlists"`
		Signature string                     `json:"signature_sha256"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.ApiError(c, err)
		return
	}
	if len(req.Wordlists) == 0 {
		common.ApiError(c, errors.New("wordlists array is required"))
		return
	}
	if len(req.Wordlists) > maxWordlistImportItems {
		common.ApiError(c, fmt.Errorf("wordlist package exceeds %d entries", maxWordlistImportItems))
		return
	}
	if expected := strings.TrimSpace(req.Signature); expected != "" {
		raw, marshalErr := common.Marshal(req.Wordlists)
		if marshalErr != nil {
			common.ApiError(c, marshalErr)
			return
		}
		verified := false
		if signature, sigErr := modelaudit.WordlistPackageSignature(raw); sigErr == nil {
			// Prefer the keyed signature: a bare checksum is verifiable by
			// anyone who can rewrite the package, so it is only a fallback for
			// installations without key material.
			verified = hmac.Equal([]byte(strings.ToLower(expected)), []byte(signature))
		} else {
			sum := sha256.Sum256(raw)
			verified = strings.EqualFold(expected, hex.EncodeToString(sum[:]))
		}
		if !verified {
			common.ApiError(c, errors.New("wordlist package signature mismatch"))
			return
		}
	}
	imported := 0
	for i := range req.Wordlists {
		item := req.Wordlists[i]
		item.Id = 0
		item.Name = strings.TrimSpace(item.Name)
		if item.Name == "" {
			continue
		}
		var existing model.ModelAuditWordlist
		if err := model.DB.Where("name = ?", item.Name).First(&existing).Error; err == nil {
			existing.Category = item.Category
			existing.MatchMode = item.MatchMode
			existing.EntriesText = item.EntriesText
			if err := model.UpdateModelAuditWordlist(&existing); err == nil {
				imported++
			}
		} else if err := model.CreateModelAuditWordlist(&item); err == nil {
			imported++
		}
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategorySecurity, "model_audit.wordlist_import",
		fmt.Sprintf("Imported %d model audit wordlists", imported))
	common.ApiSuccess(c, gin.H{"imported": imported})
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
