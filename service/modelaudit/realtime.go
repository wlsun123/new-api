package modelaudit

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	maxRealtimeTextFieldBytes = 16 << 10
	maxRealtimeTextFields     = 32
)

func init() {
	requestplugin.RegisterBuiltInRealtimeHook(handleRealtimeEvent)
}

type realtimeTextRef struct {
	Path string
	Text string
}

// handleRealtimeEvent brings Realtime conversation events into the audit
// session: client text is inspected at ingress, upstream text is inspected on
// reply, and both are accumulated for the asynchronous audit stage.
func handleRealtimeEvent(c *gin.Context, _ types.RelayFormat, direction, _ string, message []byte) ([]byte, bool, *types.NewAPIError) {
	session := GetAuditSession(c)
	if session == nil || session.Effective.BypassAll {
		return nil, false, nil
	}
	eff := session.Effective
	refs := realtimeTextFields(message)
	if len(refs) == 0 {
		return nil, false, nil
	}
	joined := joinRealtimeText(refs)
	if joined == "" {
		return nil, false, nil
	}

	if direction == "input" {
		session.mu.Lock()
		session.InputText = truncateUTF8(strings.TrimSpace(session.InputText+"\n"+joined), maxTaskTextBytes)
		session.mu.Unlock()
		if eff.AuditOnly {
			return nil, false, nil
		}
		changed := false
		if eff.PIIRedactEnabled {
			changed = redactRealtimePII(session, refs)
		}
		if eff.SyncInputEnabled {
			_, rulesChanged, apiErr := inspectRealtimeText(session, eff, "ingress", "input", refs)
			if apiErr != nil {
				return nil, true, apiErr
			}
			changed = changed || rulesChanged
		}
		if changed {
			return patchRealtimeTextFields(message, refs), false, nil
		}
		return nil, false, nil
	}

	session.mu.Lock()
	session.OutputText = truncateUTF8(strings.TrimSpace(session.OutputText+"\n"+joined), maxTaskTextBytes)
	session.mu.Unlock()
	if eff.AuditOnly {
		return nil, false, nil
	}
	changed := false
	if eff.PIIRedactEnabled {
		changed = redactRealtimePII(session, refs)
	}
	if eff.SyncOutputEnabled {
		_, rulesChanged, apiErr := inspectRealtimeText(session, eff, "reply", "output", refs)
		if apiErr != nil {
			return nil, true, apiErr
		}
		changed = changed || rulesChanged
	}
	if changed {
		return patchRealtimeTextFields(message, refs), false, nil
	}
	return nil, false, nil
}

func redactRealtimePII(session *AuditSession, refs []realtimeTextRef) bool {
	changed := false
	for i := range refs {
		redacted, hits := RedactPII(refs[i].Text)
		if len(hits) == 0 {
			continue
		}
		session.AddHits(hits...)
		session.SetSyncDecision("redact")
		if redacted != refs[i].Text {
			refs[i].Text = redacted
			changed = true
		}
	}
	return changed
}

// inspectRealtimeText runs local ingress/reply rules against the text fields.
// Remote sync detectors are skipped: a network call in a socket reader would
// stall the conversation, and the async audit stage evaluates the transcript.
func inspectRealtimeText(session *AuditSession, eff EffectivePolicy, stage, direction string, refs []realtimeTextRef) (bool, bool, *types.NewAPIError) {
	snap := DefaultEngine().Snapshot()
	changed := false
	for _, pid := range eff.MatchedPolicyIDs {
		for _, rule := range snap.rulesByPolicy[pid] {
			if rule.Stage != stage {
				continue
			}
			if rule.DetectorType == "openai_mod" || rule.DetectorType == "webhook_mod" {
				continue
			}
			for i := range refs {
				spans := findCompiledRuleTextSpans(rule, refs[i].Text, snap.compiledWordlists)
				if len(spans) == 0 {
					continue
				}
				session.AddHits(DryRunHit{
					RuleID:   rule.Id,
					RuleName: rule.Name,
					Stage:    stage,
					Category: rule.Category,
					Action:   rule.Action,
					Severity: rule.Severity,
					Matched:  spans[0].Matched,
				})
				switch rule.Action {
				case "block":
					if direction == "output" {
						session.SetSyncDecision("truncate")
					} else {
						session.SetSyncDecision("block")
					}
					return changed, changed, types.NewErrorWithStatusCode(
						errors.New("Realtime event blocked by model audit policy"),
						types.ErrorCodeAccessDenied,
						http.StatusForbidden,
						types.ErrOptionWithSkipRetry(),
					)
				case "redact":
					session.SetSyncDecision("redact")
					refs[i].Text = MaskTextSpans(refs[i].Text, spans)
					changed = true
				}
			}
		}
	}
	return changed, changed, nil
}

func realtimeTextFields(message []byte) []realtimeTextRef {
	if !gjson.ValidBytes(message) {
		return nil
	}
	var refs []realtimeTextRef
	var walk func(value gjson.Result, path string)
	walk = func(value gjson.Result, path string) {
		if len(refs) >= maxRealtimeTextFields {
			return
		}
		switch {
		case value.IsObject():
			value.ForEach(func(key, val gjson.Result) bool {
				if len(refs) >= maxRealtimeTextFields {
					return false
				}
				next := joinGjsonPath(path, key.Str)
				if val.Type == gjson.String {
					if isRealtimeTextField(key.Str) && strings.TrimSpace(val.Str) != "" && len(val.Str) <= maxRealtimeTextFieldBytes {
						refs = append(refs, realtimeTextRef{Path: next, Text: val.Str})
					}
					return true
				}
				walk(val, next)
				return true
			})
		case value.IsArray():
			idx := 0
			value.ForEach(func(_, val gjson.Result) bool {
				if len(refs) >= maxRealtimeTextFields {
					return false
				}
				walk(val, joinGjsonPath(path, strconv.Itoa(idx)))
				idx++
				return true
			})
		}
	}
	walk(gjson.ParseBytes(message), "")
	return refs
}

func isRealtimeTextField(key string) bool {
	switch key {
	case "text", "delta", "transcript", "instructions", "input":
		return true
	default:
		return false
	}
}

func joinRealtimeText(refs []realtimeTextRef) string {
	var b strings.Builder
	for _, ref := range refs {
		if strings.TrimSpace(ref.Text) == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(ref.Text)
	}
	return strings.TrimSpace(b.String())
}

func patchRealtimeTextFields(message []byte, refs []realtimeTextRef) []byte {
	patched := message
	for _, ref := range refs {
		next, err := sjson.SetBytes(patched, ref.Path, ref.Text)
		if err != nil {
			continue
		}
		patched = next
	}
	return patched
}
