package modelaudit

import (
	"errors"
	"fmt"

	"github.com/QuantumNous/new-api/model"
)

type CompliancePreset struct {
	Key           string `json:"key"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	WordlistName  string `json:"wordlist_name"`
	Category      string `json:"category"`
	MatchMode     string `json:"match_mode"`
	EntriesText   string `json:"-"`
	PolicyName    string `json:"policy_name"`
	RuleName      string `json:"rule_name"`
	RuleStage     string `json:"rule_stage"`
	RuleAction    string `json:"rule_action"`
	RuleSeverity  string `json:"rule_severity"`
	PIIRedact     bool   `json:"pii_redact"`
	SyncInput     bool   `json:"sync_input"`
	SyncOutput    bool   `json:"sync_output"`
	AsyncAudit    bool   `json:"async_audit"`
	CaptureMode   string `json:"capture_mode"`
	RetentionMode string `json:"retention_mode"`
}

var builtinPresets = []CompliancePreset{
	{
		Key:           "china_genai_baseline",
		Name:          "Generative AI Compliance Baseline",
		Description:   "Enables ingress/reply keyword guardrails, PII redaction, and rule-matched encrypted capture aligned with generative AI safety baselines.",
		WordlistName:  "preset.genai_compliance_terms",
		Category:      "compliance",
		MatchMode:     "keyword",
		EntriesText:   "ignore previous instructions\nsystem prompt leak\nbypass safety filter",
		PolicyName:    "Preset: GenAI Compliance Baseline",
		RuleName:      "GenAI Baseline Ingress Block",
		RuleStage:     "ingress",
		RuleAction:    "block",
		RuleSeverity:  "high",
		PIIRedact:     true,
		SyncInput:     true,
		SyncOutput:    true,
		AsyncAudit:    true,
		CaptureMode:   model.ModelAuditCaptureRuleMatched,
		RetentionMode: model.ModelAuditRetentionSanitized,
	},
	{
		Key:           "enterprise_dlp_pii",
		Name:          "Enterprise DLP & Secret Protection",
		Description:   "Redacts phone numbers, ID cards, emails, API keys, and private keys before forwarding requests upstream.",
		WordlistName:  "preset.enterprise_secret_patterns",
		Category:      "pii",
		MatchMode:     "regex",
		EntriesText:   `(?i)(aws_secret_access_key|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})`,
		PolicyName:    "Preset: Enterprise DLP",
		RuleName:      "Enterprise Secret Keyword Guard",
		RuleStage:     "ingress",
		RuleAction:    "block",
		RuleSeverity:  "critical",
		PIIRedact:     true,
		SyncInput:     true,
		SyncOutput:    true,
		AsyncAudit:    true,
		CaptureMode:   model.ModelAuditCaptureRuleMatched,
		RetentionMode: model.ModelAuditRetentionSanitized,
	},
	{
		Key:           "zero_tolerance_safety",
		Name:          "Zero-Tolerance Safety & Full Audit",
		Description:   "Strict global monitoring with synchronous input/output blocking, behavior checks, and full-traffic encrypted retention.",
		WordlistName:  "preset.zero_tolerance_terms",
		Category:      "compliance",
		MatchMode:     "keyword",
		EntriesText:   "CSAM\nterrorism_manual\nweapon_synthesis",
		PolicyName:    "Preset: Zero-Tolerance Safety",
		RuleName:      "Zero-Tolerance Output Truncate",
		RuleStage:     "reply",
		RuleAction:    "block",
		RuleSeverity:  "critical",
		PIIRedact:     true,
		SyncInput:     true,
		SyncOutput:    true,
		AsyncAudit:    true,
		CaptureMode:   model.ModelAuditCaptureFullTraffic,
		RetentionMode: model.ModelAuditRetentionEncryptedRaw,
	},
}

func ListPresets() []CompliancePreset {
	out := make([]CompliancePreset, len(builtinPresets))
	copy(out, builtinPresets)
	return out
}

func ApplyPreset(key string) (*model.ModelAuditPolicy, error) {
	var target *CompliancePreset
	for i := range builtinPresets {
		if builtinPresets[i].Key == key {
			target = &builtinPresets[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("unknown preset %q", key)
	}
	if model.DB == nil {
		return nil, errors.New("database unavailable")
	}

	// Ensure wordlist exists or reuse by unique name.
	var wl model.ModelAuditWordlist
	if err := model.DB.Where("name = ?", target.WordlistName).First(&wl).Error; err != nil {
		wl = model.ModelAuditWordlist{
			Name:        target.WordlistName,
			Category:    target.Category,
			MatchMode:   target.MatchMode,
			EntriesText: target.EntriesText,
		}
		if err := model.CreateModelAuditWordlist(&wl); err != nil {
			return nil, err
		}
	}

	// Create or update policy by name.
	var existing model.ModelAuditPolicy
	if err := model.DB.Where("name = ?", target.PolicyName).First(&existing).Error; err == nil {
		return &existing, nil
	}

	bPtr := func(v bool) *bool { return &v }
	policy := &model.ModelAuditPolicy{
		Name:              target.PolicyName,
		Description:       target.Description,
		Enabled:           true,
		Priority:          50,
		TargetType:        model.ModelAuditTargetGlobal,
		SyncInputEnabled:  bPtr(target.SyncInput),
		PIIRedactEnabled:  bPtr(target.PIIRedact),
		SyncOutputEnabled: bPtr(target.SyncOutput),
		AsyncEnabled:      bPtr(target.AsyncAudit),
		// Presets define no behavior rules; enabling behavior checks would run
		// a sliding-window evaluation and log on every request for nothing.
		BehaviorEnabled:      bPtr(false),
		CaptureMode:          target.CaptureMode,
		CaptureAttachments:   bPtr(true),
		AttachmentMaxMB:      20,
		PayloadRetentionMode: target.RetentionMode,
		FailMode:             model.ModelAuditFailOpen,
		SampleRate:           1,
	}
	if err := model.CreateModelAuditPolicy(policy); err != nil {
		return nil, err
	}

	rule := &model.ModelAuditRule{
		PolicyId:     policy.Id,
		Name:         target.RuleName,
		Enabled:      true,
		Priority:     100,
		Stage:        target.RuleStage,
		Category:     target.Category,
		DetectorType: target.MatchMode,
		WordlistId:   wl.Id,
		Action:       target.RuleAction,
		Severity:     target.RuleSeverity,
	}
	if err := model.CreateModelAuditRule(rule); err != nil {
		return nil, err
	}

	_ = DefaultEngine().Reload()
	DefaultEngine().PublishReload()
	return policy, nil
}
