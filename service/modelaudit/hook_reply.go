package modelaudit

import (
	"context"
	"strings"
	"sync"

	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
)

const defaultReplyOverlapUnits = 64

func init() {
	requestplugin.RegisterBuiltInReplyProvider(provideBuiltInReplyChecker)
	requestplugin.RegisterBuiltInSocketHooks(handleSocketIngress, HandleSocketReport)
}

func provideBuiltInReplyChecker(c *gin.Context, _ types.RelayFormat, _ *relaycommon.RelayInfo) requestplugin.BuiltInReplyChecker {
	session := GetAuditSession(c)
	if session == nil {
		return nil
	}
	eff := session.Effective
	if eff.BypassAll || eff.AuditOnly {
		return nil
	}
	if !eff.SyncOutputEnabled && !eff.PIIRedactEnabled {
		return nil
	}
	snap := DefaultEngine().Snapshot()
	var replyRules []model.ModelAuditRule
	for _, pid := range eff.MatchedPolicyIDs {
		for _, r := range snap.rulesByPolicy[pid] {
			if r.Stage == "reply" {
				replyRules = append(replyRules, r)
			}
		}
	}
	if len(replyRules) == 0 && !eff.PIIRedactEnabled {
		return nil
	}
	return &replyGuardChecker{
		session:    session,
		eff:        eff,
		rules:      replyRules,
		compiled:   snap.compiledWordlists,
		holdUnits:  defaultReplyOverlapUnits,
		checkedPos: make(map[int]int),
	}
}

type replyGuardChecker struct {
	mu         sync.Mutex
	session    *AuditSession
	eff        EffectivePolicy
	rules      []model.ModelAuditRule
	compiled   map[int]*compiledWordlist
	holdUnits  int
	checkedPos map[int]int
}

func (g *replyGuardChecker) ID() string   { return "model_audit_reply_guard" }
func (g *replyGuardChecker) Name() string { return "Model Audit Reply Guard" }

func (g *replyGuardChecker) Check(ctx context.Context, _ bool, outputs []jsplugin.ReplyOutput) (jsplugin.ReplyResult, error) {
	result := jsplugin.ReplyResult{
		Action: "continue",
		Hold:   g.holdUnits,
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	for _, output := range outputs {
		if output.Text == "" {
			continue
		}
		if g.eff.SyncOutputEnabled {
			for _, rule := range g.rules {
				if rule.DetectorType == "openai_mod" || rule.DetectorType == "webhook_mod" {
					if !output.Final {
						continue
					}
					res, err := EvaluateRemote(ctx, rule, output.Text, false)
					if err != nil {
						if g.eff.FailMode == model.ModelAuditFailClosed {
							g.session.SetSyncDecision("truncate")
							return jsplugin.ReplyResult{
								Action:  "stop",
								Code:    "model_audit_unavailable",
								Message: "Response blocked: audit service unavailable (fail_closed)",
							}, nil
						}
						continue
					}
					if res != nil && res.Flagged {
						hit := DryRunHit{
							RuleID:   rule.Id,
							RuleName: rule.Name,
							Stage:    rule.Stage,
							Category: res.Category,
							Action:   rule.Action,
							Severity: res.Severity,
							Matched:  res.Reason,
						}
						g.session.AddHits(hit)
						result.Findings = append(result.Findings, jsplugin.TransformFinding{
							Rule:     rule.Name,
							Category: res.Category,
							Count:    1,
						})
						if rule.Action == "block" {
							g.session.SetSyncDecision("truncate")
							return jsplugin.ReplyResult{
								Action:   "stop",
								Code:     "model_audit_blocked",
								Message:  "Response blocked by model audit policy",
								Findings: result.Findings,
							}, nil
						}
					}
					continue
				}
				if rule.DetectorType == "pii" {
					piiSpans, piiHits := FindPIISpans(output.Text)
					if len(piiSpans) == 0 {
						continue
					}
					for i := range piiHits {
						piiHits[i].RuleID = rule.Id
						piiHits[i].RuleName = rule.Name
						piiHits[i].Category = "pii"
						piiHits[i].Action = rule.Action
						piiHits[i].Severity = rule.Severity
					}
					g.session.AddHits(piiHits...)
					result.Findings = append(result.Findings, jsplugin.TransformFinding{
						Rule:     rule.Name,
						Category: "pii",
						Count:    len(piiSpans),
					})
					if rule.Action == "block" {
						g.session.SetSyncDecision("truncate")
						return jsplugin.ReplyResult{
							Action:   "stop",
							Code:     "model_audit_blocked",
							Message:  "Response blocked by model audit PII policy",
							Findings: result.Findings,
						}, nil
					}
					if rule.Action == "redact" {
						g.session.SetSyncDecision("redact")
						for _, sp := range piiSpans {
							result.Masks = append(result.Masks, jsplugin.ReplyMask{
								Index:    output.Index,
								Start:    sp.StartUTF16,
								End:      sp.EndUTF16,
								Category: sp.Category,
							})
						}
					}
					continue
				}
				spans := findCompiledRuleSpans(rule, output.Text, g.compiled)
				if len(spans) == 0 {
					continue
				}
				hit := DryRunHit{
					RuleID:   rule.Id,
					RuleName: rule.Name,
					Stage:    rule.Stage,
					Category: rule.Category,
					Action:   rule.Action,
					Severity: rule.Severity,
					Matched:  spans[0].Matched,
				}
				g.session.AddHits(hit)
				result.Findings = append(result.Findings, jsplugin.TransformFinding{
					Rule:     rule.Name,
					Category: rule.Category,
					Count:    len(spans),
				})
				switch rule.Action {
				case "block":
					g.session.SetSyncDecision("truncate")
					return jsplugin.ReplyResult{
						Action:   "stop",
						Code:     "model_audit_blocked",
						Message:  "Response blocked by model audit policy",
						Findings: result.Findings,
					}, nil
				case "redact":
					g.session.SetSyncDecision("redact")
					for _, sp := range spans {
						result.Masks = append(result.Masks, jsplugin.ReplyMask{
							Index:    output.Index,
							Start:    sp.StartUTF16,
							End:      sp.EndUTF16,
							Category: sp.Category,
						})
					}
				}
			}
		}

		if g.eff.PIIRedactEnabled {
			piiSpans, piiHits := FindPIISpans(output.Text)
			if len(piiSpans) > 0 {
				g.session.SetSyncDecision("redact")
				g.session.AddHits(piiHits...)
				for _, sp := range piiSpans {
					result.Masks = append(result.Masks, jsplugin.ReplyMask{
						Index:    output.Index,
						Start:    sp.StartUTF16,
						End:      sp.EndUTF16,
						Category: sp.Category,
					})
					result.Findings = append(result.Findings, jsplugin.TransformFinding{
						Rule:     sp.RuleName,
						Category: sp.Category,
						Count:    1,
					})
				}
			}
		}
		g.checkedPos[output.Index] = output.Offset + jsplugin.UTF16Len(output.Text)
	}

	if len(result.Masks) > 0 || len(result.Findings) > 0 {
		// Keep hold overlap active while streaming unless all outputs ended.
		allFinal := true
		for _, output := range outputs {
			if !output.Final {
				allFinal = false
				break
			}
		}
		if allFinal {
			result.Hold = 0
		}
	}
	return result, nil
}

// ExtractResponseText extracts readable assistant text from a non-stream JSON or SSE response buffer.
func ExtractResponseText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	s := string(raw)
	if !strings.Contains(s, "data:") {
		return strings.TrimSpace(s)
	}
	var b strings.Builder
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.TrimSpace(line)
		if payload, ok := strings.CutPrefix(line, "data:"); ok {
			payload = strings.TrimSpace(payload)
			if payload == "" || payload == "[DONE]" {
				continue
			}
			b.WriteString(payload)
			b.WriteByte('\n')
		}
	}
	return strings.TrimSpace(b.String())
}
