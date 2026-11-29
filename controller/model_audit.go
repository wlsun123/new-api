package controller

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service/modelaudit"
	"github.com/gin-gonic/gin"
)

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

func GetModelAuditSettings(c *gin.Context) {
	common.ApiSuccess(c, gin.H{
		"group_binding_mode": model.GetModelAuditGroupBindingMode(),
	})
}

func UpdateModelAuditSettings(c *gin.Context) {
	var req struct {
		GroupBindingMode string `json:"group_binding_mode"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		common.ApiError(c, err)
		return
	}
	if err := model.SetModelAuditGroupBindingMode(req.GroupBindingMode); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
	recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.settings_update",
		fmt.Sprintf("Updated model audit group_binding_mode to %s", req.GroupBindingMode))
	common.ApiSuccess(c, gin.H{"group_binding_mode": req.GroupBindingMode})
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
	if err := model.UpdateModelAuditRule(&r); err != nil {
		common.ApiError(c, err)
		return
	}
	reloadModelAuditEngine()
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
	})
}

func GetModelAuditEvents(c *gin.Context) {
	page, _ := strconv.Atoi(c.Query("p"))
	pageSize, _ := strconv.Atoi(c.Query("page_size"))
	userID, _ := strconv.Atoi(c.Query("user_id"))
	tokenID, _ := strconv.Atoi(c.Query("token_id"))
	startTime, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTime, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	items, total, err := model.ListModelAuditEvents(model.ModelAuditEventFilter{
		UserId:       userID,
		TokenId:      tokenID,
		ModelName:    c.Query("model"),
		SyncDecision: c.Query("sync_decision"),
		RiskLevel:    c.Query("risk_level"),
		StartTime:    startTime,
		EndTime:      endTime,
	}, page, pageSize)
	if err != nil {
		common.ApiError(c, err)
		return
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
	data, err := modelaudit.GetArtifactStore().Get(c.Request.Context(), blob.ObjectKey)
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
	if safeName := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(filepath.Base(art.Filename)); safeName != "" && safeName != "." {
		c.Header("Content-Disposition", fmt.Sprintf(`inline; filename="%s"`, safeName))
	}
	c.Data(http.StatusOK, contentType, data)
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
		Hours int `json:"hours"`
	}
	_ = c.ShouldBindJSON(&req)
	reportHTML, err := modelaudit.BuildComplianceReportHTML(req.Hours)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	recordModelAuditAdminLog(c, model.AuditCategoryOperation, "model_audit.report_export",
		fmt.Sprintf("Exported model audit compliance report (hours=%d)", req.Hours))
	filename := fmt.Sprintf("model-audit-report-%s.html", time.Now().Format("20060102-150405"))
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(reportHTML))
}
