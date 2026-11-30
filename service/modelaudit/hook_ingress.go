package modelaudit

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/sjson"
)

const (
	maxIngressDocumentBudget = 2 * time.Second
	maxAuditMultipartFiles   = 4
)

// HandleIngress runs synchronous input inspection, PII redaction, permission/behavior checks,
// and attaches response capture when needed. It returns nil if the request may proceed.
func HandleIngress(c *gin.Context, format types.RelayFormat, modelName string) *types.NewAPIError {
	_, err := runIngress(c, format, modelName, true)
	return err
}

func handleSocketIngress(c *gin.Context, format types.RelayFormat) (bool, *types.NewAPIError) {
	modelName := common.GetContextKeyString(c, constant.ContextKeyOriginalModel)
	return runIngress(c, format, modelName, false)
}

func runIngress(c *gin.Context, format types.RelayFormat, modelName string, attachHTTPWriter bool) (bool, *types.NewAPIError) {
	if c == nil {
		return false, nil
	}
	started := time.Now()
	subject := ResolveInputFromContext(c, modelName)
	eff := DefaultEngine().ResolveEffectivePolicy(subject)

	if eff.BypassAll {
		return false, nil
	}
	if eff.SampleRate < 1 && eff.SampleRate >= 0 && rand.Float64() > eff.SampleRate && !eff.SyncInputEnabled && !eff.PIIRedactEnabled {
		return false, nil
	}

	needInputWork := eff.SyncInputEnabled || eff.PIIRedactEnabled || eff.AsyncEnabled ||
		eff.BehaviorEnabled || eff.CaptureMode != model.ModelAuditCaptureOff
	needPromptText := eff.SyncInputEnabled || eff.PIIRedactEnabled || eff.AsyncEnabled ||
		eff.CaptureMode != model.ModelAuditCaptureOff

	session := &AuditSession{
		EventID:      "mae_" + common.GetUUID(),
		RequestID:    c.GetString(common.RequestIdKey),
		Format:       format,
		StartedAt:    started,
		Subject:      subject,
		Username:     c.GetString(string(constant.ContextKeyUserName)),
		ClientIP:     c.ClientIP(),
		Effective:    eff,
		SyncDecision: "allow",
	}
	// Only count requests that actually run a synchronous inspection. Requests
	// with no matched policy (or async/capture-only policies) used to inflate
	// the sync-checks KPI and depress its latency percentiles.
	if eff.SyncInputEnabled || eff.PIIRedactEnabled || eff.BehaviorEnabled {
		defer func() {
			DefaultMetrics().RecordSync(time.Since(started), session.SyncDecision)
		}()
	}
	SetAuditSession(c, session)

	// Output-only guards need the session, not the request body. This keeps the
	// gateway hot path free of body reads when no input-side feature is enabled.
	if !needInputWork {
		return false, nil
	}

	rawBody := readRawRequestBytes(c)
	// Only the bounded copies below are attached to the async task. Keeping the
	// whole body on the session made the queue's truncation ineffective.
	session.RawRequestBody = truncateBytes(rawBody, maxPayloadSideBytes)
	if c.Request != nil {
		session.MultipartContentType = c.ContentType()
	}
	isMultipart := strings.EqualFold(session.MultipartContentType, "multipart/form-data")

	// 1. Permission & behavior burst checks.
	behHits, behBlocked := EvaluateBehaviorIngress(session, rawBody)
	session.AddHits(behHits...)
	if behBlocked {
		session.SetSyncDecision("block")
		session.BlockedAtIngress = true
		return false, rejectIngress(c, session, "Request blocked by model audit permission or behavior policy")
	}

	// 2. Extract prompt text fields from JSON or multipart form bodies.
	var refs []textFieldRef
	var inputText string
	if needPromptText {
		if strings.EqualFold(session.MultipartContentType, "multipart/form-data") && len(rawBody) > 0 && c.Request != nil {
			docCtx, cancel := context.WithTimeout(c.Request.Context(), maxIngressDocumentBudget)
			inputText = extractMultipartPromptText(docCtx, c.Request.Header.Get("Content-Type"), rawBody)
			cancel()
		} else {
			refs = ExtractPromptTextFields(format, rawBody)
			var textBuilder strings.Builder
			for i, ref := range refs {
				if i > 0 {
					textBuilder.WriteByte('\n')
				}
				textBuilder.WriteString(ref.Text)
			}
			inputText = textBuilder.String()
		}
	}

	// 3. PII redaction + stored body rewrite before channel selection/parsing.
	patchedBody := rawBody
	bodyModified := false
	multipartPIIFound := false
	if eff.PIIRedactEnabled && !eff.AuditOnly {
		if len(refs) > 0 {
			var redBuilder strings.Builder
			for i, ref := range refs {
				redacted, piiHits := RedactPII(ref.Text)
				if len(piiHits) > 0 {
					session.AddHits(piiHits...)
					session.SetSyncDecision("redact")
					if next, err := sjson.SetBytes(patchedBody, ref.Path, redacted); err == nil {
						patchedBody = next
						bodyModified = true
					}
				}
				if i > 0 {
					redBuilder.WriteByte('\n')
				}
				redBuilder.WriteString(redacted)
			}
			inputText = redBuilder.String()
		} else if inputText != "" {
			redacted, piiHits := RedactPII(inputText)
			if len(piiHits) > 0 {
				session.AddHits(piiHits...)
				session.SetSyncDecision("redact")
				if isMultipart {
					// A multipart body cannot be rewritten in place without
					// rebuilding file parts and headers, so forwarding it would
					// leak the PII the policy asked to redact.
					multipartPIIFound = true
				} else {
					inputText = redacted
				}
			}
		}
	}
	session.InputText = truncateUTF8(inputText, maxTaskTextBytes)
	session.SanitizedRequestBody = truncateBytes(patchedBody, maxPayloadSideBytes)
	if multipartPIIFound {
		session.BlockedAtIngress = true
		return false, rejectIngress(c, session, "PII redaction cannot rewrite multipart uploads; remove sensitive content or submit the request as JSON")
	}

	// 4. Ingress rules (L1 local + optional L2 sync remote moderation).
	if eff.SyncInputEnabled && inputText != "" {
		snap := DefaultEngine().Snapshot()
		for _, pid := range eff.MatchedPolicyIDs {
			for _, rule := range snap.rulesByPolicy[pid] {
				if rule.Stage != "ingress" {
					continue
				}
				switch rule.DetectorType {
				case "openai_mod", "webhook_mod":
					res, err := EvaluateRemote(c.Request.Context(), rule, inputText, false)
					if err != nil {
						if eff.FailMode == model.ModelAuditFailClosed && !eff.AuditOnly {
							session.SetSyncDecision("block")
							session.BlockedAtIngress = true
							return bodyModified, rejectIngress(c, session, "Request blocked: audit service unavailable (fail_closed)")
						}
						continue
					}
					if res != nil && res.Flagged {
						session.AddHits(DryRunHit{
							RuleID:   rule.Id,
							RuleName: rule.Name,
							Stage:    "ingress",
							Category: res.Category,
							Action:   rule.Action,
							Severity: res.Severity,
							Matched:  res.Reason,
						})
						if rule.Action == "block" && !eff.AuditOnly {
							session.SetSyncDecision("block")
							session.BlockedAtIngress = true
							return bodyModified, rejectIngress(c, session, "Request blocked by model audit policy")
						}
					}
				case "pii":
					_, piiHits := FindPIISpans(inputText)
					if len(piiHits) == 0 {
						continue
					}
					for i := range piiHits {
						piiHits[i].RuleID = rule.Id
						piiHits[i].RuleName = rule.Name
						piiHits[i].Stage = "ingress"
						piiHits[i].Category = "pii"
						piiHits[i].Action = rule.Action
						piiHits[i].Severity = rule.Severity
					}
					session.AddHits(piiHits...)
					if rule.Action == "block" && !eff.AuditOnly {
						session.SetSyncDecision("block")
						session.BlockedAtIngress = true
						return bodyModified, rejectIngress(c, session, "Request blocked by model audit PII policy")
					}
					if rule.Action == "redact" && !eff.AuditOnly {
						if isMultipart {
							session.SetSyncDecision("redact")
							session.BlockedAtIngress = true
							return bodyModified, rejectIngress(c, session, "PII redaction cannot rewrite multipart uploads; remove sensitive content or submit the request as JSON")
						}
						if len(refs) > 0 {
							piiChanged := false
							for i := range refs {
								redacted, hits := RedactPII(refs[i].Text)
								if len(hits) == 0 {
									continue
								}
								if next, err := sjson.SetBytes(patchedBody, refs[i].Path, redacted); err == nil {
									patchedBody = next
									piiChanged = true
								}
							}
							if piiChanged {
								bodyModified = true
								refs = ExtractPromptTextFields(format, patchedBody)
								inputText = joinTextFieldText(refs)
							}
						} else if inputText != "" {
							inputText, _ = RedactPII(inputText)
						}
						session.SetSyncDecision("redact")
						session.InputText = truncateUTF8(inputText, maxTaskTextBytes)
						session.SanitizedRequestBody = truncateBytes(patchedBody, maxPayloadSideBytes)
					}
				default:
					matched := matchCompiledRule(rule, inputText, snap.compiledWordlists)
					if matched == "" {
						continue
					}
					session.AddHits(DryRunHit{
						RuleID:   rule.Id,
						RuleName: rule.Name,
						Stage:    "ingress",
						Category: rule.Category,
						Action:   rule.Action,
						Severity: rule.Severity,
						Matched:  matched,
					})
					if rule.Action == "block" && !eff.AuditOnly {
						session.SetSyncDecision("block")
						session.BlockedAtIngress = true
						return bodyModified, rejectIngress(c, session, "Request blocked by model audit policy")
					}
					if rule.Action == "redact" && !eff.AuditOnly {
						if isMultipart {
							session.SetSyncDecision("redact")
							session.BlockedAtIngress = true
							return bodyModified, rejectIngress(c, session, "Keyword redaction cannot rewrite multipart uploads; remove sensitive content or submit the request as JSON")
						}
						if len(refs) > 0 {
							var changed bool
							patchedBody, refs, changed = applyJSONRuleRedaction(format, patchedBody, refs, rule, snap.compiledWordlists)
							if changed {
								bodyModified = true
								inputText = joinTextFieldText(refs)
							}
						} else if inputText != "" {
							if spans := findCompiledRuleTextSpans(rule, inputText, snap.compiledWordlists); len(spans) > 0 {
								inputText = MaskTextSpans(inputText, spans)
							}
						}
						session.SetSyncDecision("redact")
						session.InputText = truncateUTF8(inputText, maxTaskTextBytes)
						session.SanitizedRequestBody = truncateBytes(patchedBody, maxPayloadSideBytes)
					}
				}
			}
		}
	}

	if bodyModified {
		session.InputText = truncateUTF8(inputText, maxTaskTextBytes)
		session.SanitizedRequestBody = truncateBytes(patchedBody, maxPayloadSideBytes)
		if err := replaceGinBody(c, patchedBody); err != nil {
			return false, types.NewError(err, types.ErrorCodeReadRequestBodyFailed, types.ErrOptionWithSkipRetry())
		}
	}

	// 5. Attach bounded response capture writer if async audit or payload capture is active.
	if attachHTTPWriter && (eff.AsyncEnabled || eff.CaptureMode != model.ModelAuditCaptureOff) {
		cw := &responseCaptureWriter{ResponseWriter: c.Writer}
		session.CaptureWriter = cw
		c.Writer = cw
	}
	return bodyModified, nil
}

func readRawRequestBytes(c *gin.Context) []byte {
	if storage, err := common.GetBodyStorage(c); err == nil && storage != nil {
		if b, readErr := storage.Bytes(); readErr == nil && len(b) > 0 {
			return b
		}
	}
	if seeker, err := common.GetRequestBody(c); err == nil && seeker != nil {
		if r, ok := seeker.(io.Reader); ok {
			if b, readErr := io.ReadAll(r); readErr == nil && len(b) > 0 {
				_, _ = seeker.Seek(0, io.SeekStart)
				return b
			}
		}
	}
	return nil
}

func applyJSONRuleRedaction(format types.RelayFormat, body []byte, refs []textFieldRef, rule model.ModelAuditRule, compiled map[int]*compiledWordlist) ([]byte, []textFieldRef, bool) {
	changed := false
	for _, ref := range refs {
		spans := findCompiledRuleTextSpans(rule, ref.Text, compiled)
		if len(spans) == 0 {
			continue
		}
		masked := MaskTextSpans(ref.Text, spans)
		if masked == ref.Text {
			continue
		}
		if next, err := sjson.SetBytes(body, ref.Path, masked); err == nil {
			body = next
			changed = true
		}
	}
	if changed {
		// Offsets shift after masking, so re-extract before the next rule runs.
		refs = ExtractPromptTextFields(format, body)
	}
	return body, refs, changed
}

func joinTextFieldText(refs []textFieldRef) string {
	var b strings.Builder
	for i, ref := range refs {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(ref.Text)
	}
	return b.String()
}

func extractMultipartPromptText(ctx context.Context, contentType string, raw []byte) string {
	fields, files, err := requestplugin.ParseMultipartSummary(contentType, raw, 10<<20)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, f := range fields {
		if strings.TrimSpace(f.Value) != "" {
			b.WriteString(f.Value)
			b.WriteByte('\n')
		}
	}
	extracted := 0
	for _, file := range files {
		if extracted >= maxAuditMultipartFiles || ctx.Err() != nil {
			break
		}
		if txt := requestplugin.ExtractDocumentText(ctx, file.MimeType, file.Filename, file.Data, 2048); txt != "" {
			b.WriteString(txt)
			b.WriteByte('\n')
			extracted++
		}
	}
	return strings.TrimSpace(b.String())
}

// HandleSocketReport finalizes a Responses WebSocket audit event with captured socket frames.
func HandleSocketReport(c *gin.Context, format types.RelayFormat, info *relaycommon.RelayInfo, rawResp []byte, apiErr *types.NewAPIError) {
	finalizeReport(c, format, info, rawResp, apiErr)
}

// HandleReport finalizes an audited request after response settlement and submits it asynchronously.
func HandleReport(c *gin.Context, format types.RelayFormat, info *relaycommon.RelayInfo, apiErr *types.NewAPIError) {
	finalizeReport(c, format, info, nil, apiErr)
}

func finalizeReport(c *gin.Context, _ types.RelayFormat, info *relaycommon.RelayInfo, rawRespOverride []byte, apiErr *types.NewAPIError) {
	session := GetAuditSession(c)
	if session == nil || session.Reported {
		return
	}
	session.Reported = true

	if session.Effective.BypassAll {
		return
	}

	needsPersist := session.BlockedAtIngress ||
		len(session.Hits) > 0 ||
		session.Effective.AsyncEnabled ||
		session.Effective.CaptureMode == model.ModelAuditCaptureFullTraffic ||
		session.Effective.BehaviorEnabled
	if !needsPersist {
		return
	}

	rawResp := rawRespOverride
	if len(rawResp) == 0 && session.CaptureWriter != nil {
		rawResp = session.CaptureWriter.Bytes()
	}
	outputText := ExtractResponseText(rawResp)
	if outputText == "" && session.OutputText != "" {
		// WebSocket sessions (Realtime) have no captured HTTP body; the
		// built-in event hook accumulates their text instead.
		outputText = session.OutputText
	}

	var attChans []int
	for _, s := range c.GetStringSlice("use_channel") {
		if id, err := strconv.Atoi(s); err == nil && id > 0 {
			attChans = append(attChans, id)
		}
	}

	var actualModel string
	var channelID, promptTokens, completionTokens, quota int
	if info != nil {
		channelID = info.ChannelId
		if info.ChannelMeta != nil {
			actualModel = info.UpstreamModelName
		}
		if info.Billing != nil {
			quota = info.FinalPreConsumedQuota
		}
	}
	if consumeLog, ok := common.GetContextKeyType[*model.RecordConsumeLogParams](c, constant.ContextKeyConsumeLog); ok && consumeLog != nil {
		promptTokens = consumeLog.PromptTokens
		completionTokens = consumeLog.CompletionTokens
		quota = consumeLog.Quota
		if consumeLog.ChannelId > 0 {
			channelID = consumeLog.ChannelId
		}
	}
	if actualModel == "" {
		actualModel = session.Subject.ModelName
	}

	latencyMs := int(time.Since(session.StartedAt).Milliseconds())
	isBlocked := session.BlockedAtIngress || session.SyncDecision == "block" || session.SyncDecision == "truncate"

	var rawContentType string
	if c.Request != nil {
		rawContentType = c.Request.Header.Get("Content-Type")
	}

	// The session must not carry the response writer into a queued/Redis task.
	session.CaptureWriter = nil
	session.Subject.ChannelID = channelID

	DefaultAsyncQueue().Enqueue(AsyncAuditTask{
		Session:            session,
		RawRequest:         session.RawRequestBody,
		SanitizedRequest:   session.SanitizedRequestBody,
		RequestContentType: rawContentType,
		RawResponse:        rawResp,
		InputText:          session.InputText,
		OutputText:         truncateUTF8(outputText, maxTaskTextBytes),
		ActualModel:        actualModel,
		ChannelID:          channelID,
		AttemptedChans:     attChans,
		PromptTokens:       promptTokens,
		CompletionTokens:   completionTokens,
		Quota:              quota,
		LatencyMs:          latencyMs,
		IsBlocked:          isBlocked,
	})
}

func rejectIngress(c *gin.Context, session *AuditSession, message string) *types.NewAPIError {
	// Persist blocked ingress event immediately via async queue (or direct if DB ready).
	HandleReport(c, session.Format, nil, nil)
	return types.NewErrorWithStatusCode(
		errors.New(message),
		types.ErrorCodeAccessDenied,
		http.StatusForbidden,
		types.ErrOptionWithSkipRetry(),
	)
}

func replaceGinBody(c *gin.Context, body []byte) error {
	stored, err := common.CreateBodyStorage(body)
	if err != nil {
		return err
	}
	if previous, ok := c.Get(common.KeyBodyStorage); ok {
		if storage, ok := previous.(common.BodyStorage); ok {
			_ = storage.Close()
		}
	}
	c.Set(common.KeyBodyStorage, stored)
	c.Set(common.KeyRequestBody, nil)
	c.Request.Body = io.NopCloser(stored)
	c.Request.ContentLength = int64(len(body))
	c.Request.MultipartForm = nil
	return nil
}
