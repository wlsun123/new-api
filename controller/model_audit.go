package controller

import (
	"errors"
	"fmt"
	"strconv"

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
