package modelaudit

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/model"
)

// ResolveInput identifies the subject and context of a model request.
type ResolveInput struct {
	UserID          int    `json:"user_id"`
	UserRole        int    `json:"user_role"`
	BillingGroup    string `json:"billing_group"`
	AuditDepartment string `json:"audit_department"`
	TokenID         int    `json:"token_id"`
	ModelName       string `json:"model_name"`
	Now             int64  `json:"now,omitempty"`
}

// EffectivePolicy is the resolved runtime configuration for a request after
// merging all matching policies across the 5-tier precedence chain:
// token > user > group > role > global.
type EffectivePolicy struct {
	GroupBindingMode   string            `json:"group_binding_mode"`
	EffectiveGroupKey  string            `json:"effective_group_key"`
	MatchedPolicyIDs   []int             `json:"matched_policy_ids"`
	MatchedTiers       []string          `json:"matched_tiers"`
	WinningTier        string            `json:"winning_tier"`
	WinningPolicyID    int               `json:"winning_policy_id"`
	BypassAll          bool              `json:"bypass_all"`
	AuditOnly          bool              `json:"audit_only"`
	SyncInputEnabled   bool              `json:"sync_input_enabled"`
	PIIRedactEnabled   bool              `json:"pii_redact_enabled"`
	SyncOutputEnabled  bool              `json:"sync_output_enabled"`
	AsyncEnabled       bool              `json:"async_enabled"`
	BehaviorEnabled    bool              `json:"behavior_enabled"`
	CaptureMode        string            `json:"capture_mode"`
	CaptureAttachments bool              `json:"capture_attachments"`
	AttachmentMaxMB    int               `json:"attachment_max_mb"`
	FailMode           string            `json:"fail_mode"`
	SampleRate         float64           `json:"sample_rate"`
	FieldSources       map[string]string `json:"field_sources"`
}

// DryRunInput runs a sandbox evaluation against a sample prompt/response.
type DryRunInput struct {
	Subject  ResolveInput `json:"subject"`
	Prompt   string       `json:"prompt"`
	Response string       `json:"response"`
}

// DryRunHit describes one matched rule during a sandbox evaluation.
type DryRunHit struct {
	RuleID   int    `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Stage    string `json:"stage"`
	Category string `json:"category"`
	Action   string `json:"action"`
	Severity string `json:"severity"`
	Matched  string `json:"matched"`
}

// DryRunResult returns the resolved policy, hits, sanitized text, and decision.
type DryRunResult struct {
	Effective       EffectivePolicy `json:"effective"`
	Decision        string          `json:"decision"`
	SanitizedPrompt string          `json:"sanitized_prompt"`
	Hits            []DryRunHit     `json:"hits"`
	LatencyMs       int64           `json:"latency_ms"`
}

type snapshot struct {
	groupBindingMode string
	policies         []model.ModelAuditPolicy
	rulesByPolicy    map[int][]model.ModelAuditRule
	wordlists        map[int]model.ModelAuditWordlist
}

// Engine caches active policies, rules, and wordlists in memory for fast
// O(1)/low-microsecond resolution on the relay hot path.
type Engine struct {
	mu   sync.RWMutex
	snap snapshot
}

var defaultEngine = NewEngine()

func DefaultEngine() *Engine {
	return defaultEngine
}

func NewEngine() *Engine {
	return &Engine{
		snap: snapshot{
			groupBindingMode: model.ModelAuditGroupBindingLinked,
			rulesByPolicy:    make(map[int][]model.ModelAuditRule),
			wordlists:        make(map[int]model.ModelAuditWordlist),
		},
	}
}

// LoadSnapshot replaces the in-memory snapshot directly (used by Reload and unit tests).
func (e *Engine) LoadSnapshot(
	groupBindingMode string,
	policies []model.ModelAuditPolicy,
	rules []model.ModelAuditRule,
	wordlists []model.ModelAuditWordlist,
) {
	if groupBindingMode != model.ModelAuditGroupBindingIndependent {
		groupBindingMode = model.ModelAuditGroupBindingLinked
	}

	copiedPolicies := make([]model.ModelAuditPolicy, len(policies))
	copy(copiedPolicies, policies)
	sort.SliceStable(copiedPolicies, func(i, j int) bool {
		if copiedPolicies[i].Priority != copiedPolicies[j].Priority {
			return copiedPolicies[i].Priority < copiedPolicies[j].Priority
		}
		return copiedPolicies[i].Id < copiedPolicies[j].Id
	})

	rulesMap := make(map[int][]model.ModelAuditRule)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		rulesMap[r.PolicyId] = append(rulesMap[r.PolicyId], r)
	}
	for pid := range rulesMap {
		sort.SliceStable(rulesMap[pid], func(i, j int) bool {
			if rulesMap[pid][i].Priority != rulesMap[pid][j].Priority {
				return rulesMap[pid][i].Priority > rulesMap[pid][j].Priority
			}
			return rulesMap[pid][i].Id < rulesMap[pid][j].Id
		})
	}

	wlMap := make(map[int]model.ModelAuditWordlist, len(wordlists))
	for _, w := range wordlists {
		wlMap[w.Id] = w
	}

	e.mu.Lock()
	e.snap = snapshot{
		groupBindingMode: groupBindingMode,
		policies:         copiedPolicies,
		rulesByPolicy:    rulesMap,
		wordlists:        wlMap,
	}
	e.mu.Unlock()
}

// Reload refreshes the engine snapshot from the primary database.
func (e *Engine) Reload() error {
	policies, err := model.ListModelAuditPolicies()
	if err != nil {
		return err
	}
	rules, err := model.ListModelAuditRules(0)
	if err != nil {
		return err
	}
	wordlists, err := model.ListModelAuditWordlists()
	if err != nil {
		return err
	}
	mode := model.GetModelAuditGroupBindingMode()
	e.LoadSnapshot(mode, policies, rules, wordlists)
	return nil
}

func tierOrder() []string {
	return []string{
		model.ModelAuditTargetGlobal,
		model.ModelAuditTargetRole,
		model.ModelAuditTargetGroup,
		model.ModelAuditTargetUser,
		model.ModelAuditTargetToken,
	}
}

func tierLabel(tier, name string) string {
	return fmt.Sprintf("%s:%s", tier, name)
}

func matchTarget(p model.ModelAuditPolicy, in ResolveInput, groupKey string) bool {
	targetID := strings.TrimSpace(p.TargetId)
	switch p.TargetType {
	case model.ModelAuditTargetGlobal:
		return true
	case model.ModelAuditTargetRole:
		return targetID == strconv.Itoa(in.UserRole) || strings.EqualFold(targetID, roleName(in.UserRole))
	case model.ModelAuditTargetGroup:
		return groupKey != "" && strings.EqualFold(targetID, groupKey)
	case model.ModelAuditTargetUser:
		return in.UserID > 0 && targetID == strconv.Itoa(in.UserID)
	case model.ModelAuditTargetToken:
		return in.TokenID > 0 && targetID == strconv.Itoa(in.TokenID)
	default:
		return false
	}
}

func roleName(role int) string {
	switch {
	case role >= 100:
		return "root"
	case role >= 10:
		return "admin"
	default:
		return "common"
	}
}

// ResolveEffectivePolicy computes the final merged policy and per-field source
// attribution across the 5-tier precedence chain.
func (e *Engine) ResolveEffectivePolicy(in ResolveInput) EffectivePolicy {
	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()

	now := in.Now
	if now == 0 {
		now = time.Now().Unix()
	}

	groupKey := strings.TrimSpace(in.BillingGroup)
	if snap.groupBindingMode == model.ModelAuditGroupBindingIndependent {
		groupKey = strings.TrimSpace(in.AuditDepartment)
	}

	eff := EffectivePolicy{
		GroupBindingMode:  snap.groupBindingMode,
		EffectiveGroupKey: groupKey,
		CaptureMode:       model.ModelAuditCaptureOff,
		AttachmentMaxMB:   20,
		FailMode:          model.ModelAuditFailOpen,
		SampleRate:        1,
		FieldSources: map[string]string{
			"bypass_all":          "default",
			"audit_only":          "default",
			"sync_input_enabled":  "default",
			"pii_redact_enabled":  "default",
			"sync_output_enabled": "default",
			"async_enabled":       "default",
			"behavior_enabled":    "default",
			"capture_mode":        "default",
			"capture_attachments": "default",
			"fail_mode":           "default",
		},
	}

	tierSeen := make(map[string]bool)
	for _, tier := range tierOrder() {
		for _, p := range snap.policies {
			if !p.Enabled || p.TargetType != tier {
				continue
			}
			if p.ExpiresAt > 0 && now >= p.ExpiresAt {
				continue
			}
			if !matchTarget(p, in, groupKey) {
				continue
			}

			src := tierLabel(tier, p.Name)
			eff.MatchedPolicyIDs = append(eff.MatchedPolicyIDs, p.Id)
			if !tierSeen[tier] {
				tierSeen[tier] = true
				eff.MatchedTiers = append(eff.MatchedTiers, tier)
			}
			eff.WinningTier = tier
			eff.WinningPolicyID = p.Id

			if p.BypassAll {
				eff.BypassAll = true
				eff.FieldSources["bypass_all"] = src
			}
			if p.AuditOnly {
				eff.AuditOnly = true
				eff.FieldSources["audit_only"] = src
			}
			if p.SyncInputEnabled != nil {
				eff.SyncInputEnabled = *p.SyncInputEnabled
				eff.FieldSources["sync_input_enabled"] = src
			}
			if p.PIIRedactEnabled != nil {
				eff.PIIRedactEnabled = *p.PIIRedactEnabled
				eff.FieldSources["pii_redact_enabled"] = src
			}
			if p.SyncOutputEnabled != nil {
				eff.SyncOutputEnabled = *p.SyncOutputEnabled
				eff.FieldSources["sync_output_enabled"] = src
			}
			if p.AsyncEnabled != nil {
				eff.AsyncEnabled = *p.AsyncEnabled
				eff.FieldSources["async_enabled"] = src
			}
			if p.BehaviorEnabled != nil {
				eff.BehaviorEnabled = *p.BehaviorEnabled
				eff.FieldSources["behavior_enabled"] = src
			}
			if p.CaptureMode != "" {
				eff.CaptureMode = p.CaptureMode
				eff.FieldSources["capture_mode"] = src
			}
			if p.CaptureAttachments != nil {
				eff.CaptureAttachments = *p.CaptureAttachments
				eff.FieldSources["capture_attachments"] = src
			}
			if p.AttachmentMaxMB > 0 {
				eff.AttachmentMaxMB = p.AttachmentMaxMB
			}
			if p.FailMode != "" {
				eff.FailMode = p.FailMode
				eff.FieldSources["fail_mode"] = src
			}
			if p.SampleRate >= 0 && p.SampleRate <= 1 {
				eff.SampleRate = p.SampleRate
			}
		}
	}

	// Enforce bypass_all and audit_only semantics cleanly after merge.
	if eff.BypassAll {
		eff.SyncInputEnabled = false
		eff.PIIRedactEnabled = false
		eff.SyncOutputEnabled = false
		eff.AsyncEnabled = false
		eff.BehaviorEnabled = false
		eff.CaptureMode = model.ModelAuditCaptureOff
		eff.CaptureAttachments = false
		bypassSrc := "bypass_all(" + eff.FieldSources["bypass_all"] + ")"
		eff.FieldSources["sync_input_enabled"] = bypassSrc
		eff.FieldSources["pii_redact_enabled"] = bypassSrc
		eff.FieldSources["sync_output_enabled"] = bypassSrc
		eff.FieldSources["async_enabled"] = bypassSrc
		eff.FieldSources["behavior_enabled"] = bypassSrc
		eff.FieldSources["capture_mode"] = bypassSrc
	} else if eff.AuditOnly {
		eff.SyncInputEnabled = false
		eff.PIIRedactEnabled = false
		eff.SyncOutputEnabled = false
		auditOnlySrc := "audit_only(" + eff.FieldSources["audit_only"] + ")"
		eff.FieldSources["sync_input_enabled"] = auditOnlySrc
		eff.FieldSources["pii_redact_enabled"] = auditOnlySrc
		eff.FieldSources["sync_output_enabled"] = auditOnlySrc
	}

	return eff
}

var (
	piiPhoneRE  = regexp.MustCompile(`\b1[3-9]\d{9}\b`)
	piiIDCardRE = regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
	piiAPIKeyRE = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{12,}\b`)
)

// DryRun simulates local L1 policy evaluation on a sample prompt/response.
func (e *Engine) DryRun(in DryRunInput) DryRunResult {
	start := time.Now()
	eff := e.ResolveEffectivePolicy(in.Subject)
	res := DryRunResult{
		Effective:       eff,
		Decision:        "allow",
		SanitizedPrompt: in.Prompt,
	}
	if eff.BypassAll {
		res.Decision = "bypass"
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	e.mu.RLock()
	snap := e.snap
	e.mu.RUnlock()

	sanitized := in.Prompt
	if eff.PIIRedactEnabled {
		if piiPhoneRE.MatchString(sanitized) {
			sanitized = piiPhoneRE.ReplaceAllString(sanitized, "[PHONE_REDACTED]")
			res.Hits = append(res.Hits, DryRunHit{
				RuleName: "builtin.pii.phone",
				Stage:    "ingress",
				Category: "pii",
				Action:   "redact",
				Severity: "medium",
				Matched:  "phone_number",
			})
			res.Decision = "redact"
		}
		if piiIDCardRE.MatchString(sanitized) {
			sanitized = piiIDCardRE.ReplaceAllString(sanitized, "[ID_CARD_REDACTED]")
			res.Hits = append(res.Hits, DryRunHit{
				RuleName: "builtin.pii.id_card",
				Stage:    "ingress",
				Category: "pii",
				Action:   "redact",
				Severity: "high",
				Matched:  "id_card",
			})
			res.Decision = "redact"
		}
		if piiAPIKeyRE.MatchString(sanitized) {
			sanitized = piiAPIKeyRE.ReplaceAllString(sanitized, "[API_KEY_REDACTED]")
			res.Hits = append(res.Hits, DryRunHit{
				RuleName: "builtin.pii.api_key",
				Stage:    "ingress",
				Category: "pii",
				Action:   "redact",
				Severity: "high",
				Matched:  "api_key",
			})
			res.Decision = "redact"
		}
	}

	for _, pid := range eff.MatchedPolicyIDs {
		for _, rule := range snap.rulesByPolicy[pid] {
			targetText := in.Prompt
			if rule.Stage == "reply" {
				targetText = in.Response
			}
			if targetText == "" {
				continue
			}
			matched := matchLocalRule(rule, targetText, snap.wordlists)
			if matched == "" {
				continue
			}
			res.Hits = append(res.Hits, DryRunHit{
				RuleID:   rule.Id,
				RuleName: rule.Name,
				Stage:    rule.Stage,
				Category: rule.Category,
				Action:   rule.Action,
				Severity: rule.Severity,
				Matched:  matched,
			})
			if rule.Action == "block" && !eff.AuditOnly {
				if rule.Stage == "reply" && eff.SyncOutputEnabled {
					res.Decision = "truncate"
				} else if rule.Stage == "ingress" && eff.SyncInputEnabled {
					res.Decision = "block"
				}
			}
		}
	}

	res.SanitizedPrompt = sanitized
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}

func matchLocalRule(rule model.ModelAuditRule, text string, wordlists map[int]model.ModelAuditWordlist) string {
	wl, ok := wordlists[rule.WordlistId]
	if !ok || strings.TrimSpace(wl.EntriesText) == "" {
		return ""
	}
	lowerText := strings.ToLower(text)
	for _, rawLine := range strings.Split(wl.EntriesText, "\n") {
		entry := strings.TrimSpace(rawLine)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		switch wl.MatchMode {
		case "regex":
			if re, err := regexp.Compile(entry); err == nil {
				if m := re.FindString(text); m != "" {
					return m
				}
			}
		case "exact":
			if strings.EqualFold(strings.TrimSpace(text), entry) {
				return entry
			}
		default: // keyword
			if strings.Contains(lowerText, strings.ToLower(entry)) {
				return entry
			}
		}
	}
	return ""
}
