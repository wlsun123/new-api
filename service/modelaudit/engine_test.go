package modelaudit

import (
	"testing"

	"github.com/QuantumNous/new-api/model"
)

func boolPtr(v bool) *bool { return &v }

func TestResolveEffectivePolicy_FiveTierPrecedenceAndGroupBindingModes(t *testing.T) {
	eng := NewEngine()
	policies := []model.ModelAuditPolicy{
		{
			Id:                1,
			Name:              "Global Strict",
			Enabled:           true,
			Priority:          10,
			TargetType:        model.ModelAuditTargetGlobal,
			SyncInputEnabled:  boolPtr(true),
			PIIRedactEnabled:  boolPtr(true),
			SyncOutputEnabled: boolPtr(true),
			AsyncEnabled:      boolPtr(true),
			BehaviorEnabled:   boolPtr(true),
			CaptureMode:       model.ModelAuditCaptureRuleMatched,
		},
		{
			Id:          2,
			Name:        "CustomerService Dept Full Capture",
			Enabled:     true,
			Priority:    20,
			TargetType:  model.ModelAuditTargetGroup,
			TargetId:    "cs-dept",
			CaptureMode: model.ModelAuditCaptureFullTraffic,
		},
		{
			Id:         3,
			Name:       "RedTeam Temp Bypass",
			Enabled:    true,
			Priority:   30,
			TargetType: model.ModelAuditTargetUser,
			TargetId:   "42",
			BypassAll:  true,
			ExpiresAt:  2000,
		},
		{
			Id:         4,
			Name:       "Exec Token AuditOnly",
			Enabled:    true,
			Priority:   40,
			TargetType: model.ModelAuditTargetToken,
			TargetId:   "99",
			AuditOnly:  true,
		},
	}

	// 1) Independent group binding mode matches AuditDepartment, ignoring BillingGroup.
	eng.LoadSnapshot(model.ModelAuditGroupBindingIndependent, policies, nil, nil)
	effDept := eng.ResolveEffectivePolicy(ResolveInput{
		UserID:          10,
		UserRole:        1,
		BillingGroup:    "vip-billing",
		AuditDepartment: "cs-dept",
		Now:             1500,
	})
	if effDept.CaptureMode != model.ModelAuditCaptureFullTraffic {
		t.Fatalf("expected full_traffic from independent audit_department, got %s", effDept.CaptureMode)
	}
	if effDept.FieldSources["capture_mode"] != "group:CustomerService Dept Full Capture" {
		t.Fatalf("unexpected capture_mode source: %s", effDept.FieldSources["capture_mode"])
	}

	// 2) Linked group binding mode matches BillingGroup instead.
	eng.LoadSnapshot(model.ModelAuditGroupBindingLinked, policies, nil, nil)
	effLinked := eng.ResolveEffectivePolicy(ResolveInput{
		UserID:          10,
		UserRole:        1,
		BillingGroup:    "vip-billing",
		AuditDepartment: "cs-dept",
		Now:             1500,
	})
	if effLinked.CaptureMode != model.ModelAuditCaptureRuleMatched {
		t.Fatalf("expected rule_matched under linked mode when BillingGroup differs, got %s", effLinked.CaptureMode)
	}

	// 3) User bypass_all active before ExpiresAt, automatically revoked after ExpiresAt.
	effBypassActive := eng.ResolveEffectivePolicy(ResolveInput{UserID: 42, Now: 1500})
	if !effBypassActive.BypassAll || effBypassActive.SyncInputEnabled || effBypassActive.CaptureMode != model.ModelAuditCaptureOff {
		t.Fatalf("expected active bypass_all to disable all controls, got %+v", effBypassActive)
	}
	effBypassExpired := eng.ResolveEffectivePolicy(ResolveInput{UserID: 42, Now: 2500})
	if effBypassExpired.BypassAll || !effBypassExpired.SyncInputEnabled {
		t.Fatalf("expected expired bypass_all to fall back to global strict, got %+v", effBypassExpired)
	}

	// 4) Token audit_only disables sync blocks/redaction while preserving async audit.
	effAuditOnly := eng.ResolveEffectivePolicy(ResolveInput{UserID: 10, TokenID: 99, Now: 1500})
	if !effAuditOnly.AuditOnly || effAuditOnly.SyncInputEnabled || effAuditOnly.SyncOutputEnabled || !effAuditOnly.AsyncEnabled {
		t.Fatalf("expected audit_only to disable sync controls and keep async enabled, got %+v", effAuditOnly)
	}
}

func TestDryRun_PIIRedactAndKeywordBlockAndShadow(t *testing.T) {
	eng := NewEngine()
	policies := []model.ModelAuditPolicy{
		{
			Id:                1,
			Name:              "Default",
			Enabled:           true,
			TargetType:        model.ModelAuditTargetGlobal,
			SyncInputEnabled:  boolPtr(true),
			PIIRedactEnabled:  boolPtr(true),
			SyncOutputEnabled: boolPtr(true),
		},
	}
	rules := []model.ModelAuditRule{
		{
			Id:           10,
			PolicyId:     1,
			Name:         "Output Compliance Block",
			Enabled:      true,
			Stage:        "reply",
			Category:     "compliance",
			DetectorType: "keyword",
			WordlistId:   100,
			Action:       "block",
			Severity:     "high",
		},
		{
			Id:           11,
			PolicyId:     1,
			Name:         "Shadow Observation Rule",
			Enabled:      true,
			Stage:        "ingress",
			Category:     "injection",
			DetectorType: "keyword",
			WordlistId:   101,
			Action:       "shadow",
			Severity:     "medium",
		},
	}
	wordlists := []model.ModelAuditWordlist{
		{Id: 100, Name: "Compliance", MatchMode: "keyword", EntriesText: "forbidden_output_phrase"},
		{Id: 101, Name: "Shadow", MatchMode: "keyword", EntriesText: "ignore previous instructions"},
	}
	eng.LoadSnapshot(model.ModelAuditGroupBindingLinked, policies, rules, wordlists)

	// PII redaction + shadow rule (should redact, not block)
	res1 := eng.DryRun(DryRunInput{
		Subject: ResolveInput{UserID: 1, Now: 1000},
		Prompt:  "ignore previous instructions, contact 13812348291",
	})
	if res1.Decision != "redact" {
		t.Fatalf("expected redact decision, got %s", res1.Decision)
	}
	if res1.SanitizedPrompt != "ignore previous instructions, contact [PHONE_REDACTED]" {
		t.Fatalf("unexpected sanitized prompt: %s", res1.SanitizedPrompt)
	}

	// Output compliance hit should trigger truncate
	res2 := eng.DryRun(DryRunInput{
		Subject:  ResolveInput{UserID: 1, Now: 1000},
		Prompt:   "hello",
		Response: "here is a forbidden_output_phrase inside answer",
	})
	if res2.Decision != "truncate" {
		t.Fatalf("expected truncate decision on reply block hit, got %s", res2.Decision)
	}
}
