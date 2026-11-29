package model

import (
	"errors"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
)

const (
	ModelAuditTargetGlobal = "global"
	ModelAuditTargetRole   = "role"
	ModelAuditTargetGroup  = "group"
	ModelAuditTargetUser   = "user"
	ModelAuditTargetToken  = "token"

	ModelAuditCaptureOff         = "off"
	ModelAuditCaptureRuleMatched = "rule_matched"
	ModelAuditCaptureFullTraffic = "full_traffic"

	ModelAuditFailOpen   = "fail_open"
	ModelAuditFailClosed = "fail_closed"

	ModelAuditGroupBindingLinked      = "linked"
	ModelAuditGroupBindingIndependent = "independent"

	ModelAuditRetentionSummaryOnly  = "summary_only"
	ModelAuditRetentionSanitized    = "sanitized"
	ModelAuditRetentionEncryptedRaw = "encrypted_raw"

	OptionKeyModelAuditGroupBindingMode = "ModelAuditGroupBindingMode"
)

// ModelAuditPolicy defines scoped audit switches, bypass exemptions, and
// capture settings at one of the five precedence tiers:
// token > user > group > role > global.
type ModelAuditPolicy struct {
	Id                   int     `json:"id"`
	Name                 string  `json:"name" gorm:"type:varchar(128);not null"`
	Description          string  `json:"description" gorm:"type:varchar(512);default:''"`
	Enabled              bool    `json:"enabled" gorm:"index"`
	Priority             int     `json:"priority" gorm:"default:100;index"`
	TargetType           string  `json:"target_type" gorm:"type:varchar(24);not null;index:idx_audit_policy_target,priority:1"`
	TargetId             string  `json:"target_id" gorm:"type:varchar(128);default:'';index:idx_audit_policy_target,priority:2"`
	BypassAll            bool    `json:"bypass_all"`
	AuditOnly            bool    `json:"audit_only"`
	ExpiresAt            int64   `json:"expires_at" gorm:"type:bigint;default:0;index"`
	ScopeJson            string  `json:"scope_json" gorm:"type:text"`
	SyncInputEnabled     *bool   `json:"sync_input_enabled"`
	PIIRedactEnabled     *bool   `json:"pii_redact_enabled"`
	SyncOutputEnabled    *bool   `json:"sync_output_enabled"`
	AsyncEnabled         *bool   `json:"async_enabled"`
	BehaviorEnabled      *bool   `json:"behavior_enabled"`
	CaptureMode          string  `json:"capture_mode" gorm:"type:varchar(24);default:''"`
	CaptureAttachments   *bool   `json:"capture_attachments"`
	AttachmentMaxMB      int     `json:"attachment_max_mb" gorm:"default:0"`
	PayloadRetentionMode string  `json:"payload_retention_mode" gorm:"type:varchar(24);default:''"`
	FailMode             string  `json:"fail_mode" gorm:"type:varchar(24);default:''"`
	SampleRate           float64 `json:"sample_rate" gorm:"default:1"`
	CreatedAt            int64   `json:"created_at" gorm:"type:bigint;index"`
	UpdatedAt            int64   `json:"updated_at" gorm:"type:bigint"`
}

// ModelAuditRule defines a single detection rule bound to a policy.
type ModelAuditRule struct {
	Id           int    `json:"id"`
	PolicyId     int    `json:"policy_id" gorm:"index"`
	Name         string `json:"name" gorm:"type:varchar(128);not null"`
	Enabled      bool   `json:"enabled" gorm:"index"`
	Priority     int    `json:"priority" gorm:"default:100"`
	Stage        string `json:"stage" gorm:"type:varchar(24);not null;index"`    // ingress, reply, async, behavior
	Category     string `json:"category" gorm:"type:varchar(32);not null;index"` // pii, compliance, injection, permission, anomaly
	DetectorType string `json:"detector_type" gorm:"type:varchar(32);not null"`  // keyword, regex, pii, openai_mod, webhook_mod, redis_window
	WordlistId   int    `json:"wordlist_id" gorm:"default:0;index"`
	ConfigJson   string `json:"config_json" gorm:"type:text"`
	Action       string `json:"action" gorm:"type:varchar(24);not null"`   // shadow, log, redact, block, alert, disable_token
	Severity     string `json:"severity" gorm:"type:varchar(16);not null"` // low, medium, high, critical
	CreatedAt    int64  `json:"created_at" gorm:"type:bigint"`
	UpdatedAt    int64  `json:"updated_at" gorm:"type:bigint"`
}

// ModelAuditWordlist stores reusable keyword or regex dictionaries.
type ModelAuditWordlist struct {
	Id          int    `json:"id"`
	Name        string `json:"name" gorm:"type:varchar(128);not null;uniqueIndex"`
	Category    string `json:"category" gorm:"type:varchar(32);not null;index"`
	MatchMode   string `json:"match_mode" gorm:"type:varchar(16);not null;default:'keyword'"` // keyword, exact, regex
	EntriesText string `json:"entries_text" gorm:"type:text"`
	Version     int    `json:"version" gorm:"default:1"`
	CreatedAt   int64  `json:"created_at" gorm:"type:bigint"`
	UpdatedAt   int64  `json:"updated_at" gorm:"type:bigint"`
}

func (p *ModelAuditPolicy) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("policy name is required")
	}
	switch p.TargetType {
	case ModelAuditTargetGlobal, ModelAuditTargetRole, ModelAuditTargetGroup, ModelAuditTargetUser, ModelAuditTargetToken:
	default:
		return errors.New("invalid policy target_type")
	}
	if p.TargetType != ModelAuditTargetGlobal && strings.TrimSpace(p.TargetId) == "" {
		return errors.New("target_id is required for non-global policies")
	}
	if p.CaptureMode != "" &&
		p.CaptureMode != ModelAuditCaptureOff &&
		p.CaptureMode != ModelAuditCaptureRuleMatched &&
		p.CaptureMode != ModelAuditCaptureFullTraffic {
		return errors.New("invalid capture_mode")
	}
	if p.FailMode != "" && p.FailMode != ModelAuditFailOpen && p.FailMode != ModelAuditFailClosed {
		return errors.New("invalid fail_mode")
	}
	if p.PayloadRetentionMode != "" &&
		p.PayloadRetentionMode != ModelAuditRetentionSummaryOnly &&
		p.PayloadRetentionMode != ModelAuditRetentionSanitized &&
		p.PayloadRetentionMode != ModelAuditRetentionEncryptedRaw {
		return errors.New("invalid payload_retention_mode")
	}
	if p.SampleRate < 0 || p.SampleRate > 1 {
		return errors.New("sample_rate must be between 0 and 1")
	}
	if strings.TrimSpace(p.ScopeJson) != "" {
		var check map[string]any
		if err := common.UnmarshalJsonStr(p.ScopeJson, &check); err != nil {
			return errors.New("invalid scope_json")
		}
	}
	return nil
}

func (r *ModelAuditRule) Validate() error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return errors.New("rule name is required")
	}
	switch r.Stage {
	case "ingress", "reply", "async", "behavior":
	default:
		return errors.New("invalid rule stage")
	}
	switch r.Action {
	case "shadow", "log", "redact", "block", "alert", "disable_token":
	default:
		return errors.New("invalid rule action")
	}
	switch r.Severity {
	case "low", "medium", "high", "critical":
	default:
		return errors.New("invalid rule severity")
	}
	return nil
}

func ListModelAuditPolicies() ([]ModelAuditPolicy, error) {
	var policies []ModelAuditPolicy
	err := DB.Order("priority desc, id asc").Find(&policies).Error
	return policies, err
}

func GetModelAuditPolicyByID(id int) (*ModelAuditPolicy, error) {
	var policy ModelAuditPolicy
	if err := DB.First(&policy, id).Error; err != nil {
		return nil, err
	}
	return &policy, nil
}

func CreateModelAuditPolicy(p *ModelAuditPolicy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	now := common.GetTimestamp()
	p.CreatedAt = now
	p.UpdatedAt = now
	if err := DB.Create(p).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func UpdateModelAuditPolicy(p *ModelAuditPolicy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	p.UpdatedAt = common.GetTimestamp()
	if err := DB.Save(p).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func DeleteModelAuditPolicy(id int) error {
	return DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("policy_id = ?", id).Delete(&ModelAuditRule{}).Error; err != nil {
			return err
		}
		if err := tx.Delete(&ModelAuditPolicy{}, id).Error; err != nil {
			return err
		}
		return bumpSyncTopic(tx, SyncTopicModelAudit)
	})
}

func ListModelAuditRules(policyId int) ([]ModelAuditRule, error) {
	var rules []ModelAuditRule
	tx := DB.Order("priority desc, id asc")
	if policyId > 0 {
		tx = tx.Where("policy_id = ?", policyId)
	}
	err := tx.Find(&rules).Error
	return rules, err
}

func CreateModelAuditRule(r *ModelAuditRule) error {
	if err := r.Validate(); err != nil {
		return err
	}
	now := common.GetTimestamp()
	r.CreatedAt = now
	r.UpdatedAt = now
	if err := DB.Create(r).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func UpdateModelAuditRule(r *ModelAuditRule) error {
	if err := r.Validate(); err != nil {
		return err
	}
	r.UpdatedAt = common.GetTimestamp()
	if err := DB.Save(r).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func DeleteModelAuditRule(id int) error {
	if err := DB.Delete(&ModelAuditRule{}, id).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func ListModelAuditWordlists() ([]ModelAuditWordlist, error) {
	var lists []ModelAuditWordlist
	err := DB.Order("id asc").Find(&lists).Error
	return lists, err
}

func CreateModelAuditWordlist(w *ModelAuditWordlist) error {
	w.Name = strings.TrimSpace(w.Name)
	if w.Name == "" {
		return errors.New("wordlist name is required")
	}
	now := common.GetTimestamp()
	w.Version = 1
	w.CreatedAt = now
	w.UpdatedAt = now
	if err := DB.Create(w).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func UpdateModelAuditWordlist(w *ModelAuditWordlist) error {
	w.Name = strings.TrimSpace(w.Name)
	if w.Name == "" {
		return errors.New("wordlist name is required")
	}
	w.Version++
	w.UpdatedAt = common.GetTimestamp()
	if err := DB.Save(w).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

func DeleteModelAuditWordlist(id int) error {
	if err := DB.Delete(&ModelAuditWordlist{}, id).Error; err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}

// GetModelAuditGroupBindingMode returns whether group-tier policies bind to
// new-api's billing Group ("linked") or to User.AuditDepartment ("independent").
func GetModelAuditGroupBindingMode() string {
	var opt Option
	if err := DB.Where("key = ?", OptionKeyModelAuditGroupBindingMode).First(&opt).Error; err == nil {
		if opt.Value == ModelAuditGroupBindingIndependent {
			return ModelAuditGroupBindingIndependent
		}
	}
	return ModelAuditGroupBindingLinked
}

func SetModelAuditGroupBindingMode(mode string) error {
	if mode != ModelAuditGroupBindingLinked && mode != ModelAuditGroupBindingIndependent {
		return errors.New("group_binding_mode must be 'linked' or 'independent'")
	}
	if err := UpdateOption(OptionKeyModelAuditGroupBindingMode, mode); err != nil {
		return err
	}
	BumpSyncTopic(SyncTopicModelAudit)
	return nil
}
