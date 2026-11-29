package modelaudit

import (
	"bytes"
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
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/sjson"
)

// HandleIngress runs synchronous input inspection, PII redaction, permission/behavior checks,
// and attaches response capture when needed. It returns nil if the request may proceed.
func HandleIngress(c *gin.Context, format types.RelayFormat, modelName string) *types.NewAPIError {
	if c == nil {
		return nil
	}
	subject := ResolveInputFromContext(c, modelName)
	eff := DefaultEngine().ResolveEffectivePolicy(subject)

	if eff.SampleRate < 1 && eff.SampleRate >= 0 && rand.Float64() > eff.SampleRate && !eff.SyncInputEnabled && !eff.PIIRedactEnabled {
		return nil
	}

	session := &AuditSession{
		EventID:      "mae_" + common.GetUUID(),
		RequestID:    c.GetString(common.RequestIdKey),
		Format:       format,
		StartedAt:    time.Now(),
		Subject:      subject,
		Username:     c.GetString(string(constant.ContextKeyUserName)),
		ClientIP:     c.ClientIP(),
		Effective:    eff,
		SyncDecision: "allow",
	}
	if eff.BypassAll {
		session.SyncDecision = "bypass"
		SetAuditSession(c, session)
		return nil
	}
	SetAuditSession(c, session)

	var rawBody []byte
	if storage, err := common.GetBodyStorage(c); err == nil && storage != nil {
		if b, readErr := storage.Bytes(); readErr == nil {
			rawBody = b
		}
	}
	session.RawRequestBody = bytes.Clone(rawBody)

	// 1. Permission & behavior burst checks.
	behHits, behBlocked := EvaluateBehaviorIngress(session, rawBody)
	session.AddHits(behHits...)
	if behBlocked {
		session.SetSyncDecision("block")
		session.BlockedAtIngress = true
		return rejectIngress(c, session, "Request blocked by model audit permission or behavior policy")
	}

	// 2. Extract prompt text fields from JSON bodies.
	refs := ExtractPromptTextFields(format, rawBody)
	var textBuilder strings.Builder
	for i, ref := range refs {
		if i > 0 {
			textBuilder.WriteByte('\n')
		}
		textBuilder.WriteString(ref.Text)
	}
	inputText := textBuilder.String()

	// 3. PII redaction + stored body rewrite before channel selection/parsing.
	patchedBody := rawBody
	bodyModified := false
	if eff.PIIRedactEnabled && !eff.AuditOnly && len(refs) > 0 {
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
	}
	session.InputText = inputText
	session.SanitizedRequestBody = patchedBody

	if bodyModified {
		if err := replaceGinBody(c, patchedBody); err != nil {
			return types.NewError(err, types.ErrorCodeReadRequestBodyFailed, types.ErrOptionWithSkipRetry())
		}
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
							return rejectIngress(c, session, "Request blocked: audit service unavailable (fail_closed)")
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
							return rejectIngress(c, session, "Request blocked by model audit policy")
						}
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
						return rejectIngress(c, session, "Request blocked by model audit policy")
					}
				}
			}
		}
	}

	// 5. Attach bounded response capture writer if async audit or payload capture is active.
	if eff.AsyncEnabled || eff.CaptureMode != model.ModelAuditCaptureOff {
		cw := &responseCaptureWriter{ResponseWriter: c.Writer}
		session.CaptureWriter = cw
		c.Writer = cw
	}
	return nil
}

// HandleReport finalizes an audited request after response settlement and submits it asynchronously.
func HandleReport(c *gin.Context, _ types.RelayFormat, info *relaycommon.RelayInfo, apiErr *types.NewAPIError) {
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

	var rawResp []byte
	if session.CaptureWriter != nil {
		rawResp = session.CaptureWriter.Bytes()
	}
	outputText := ExtractResponseText(rawResp)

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

	DefaultAsyncQueue().Enqueue(AsyncAuditTask{
		Session:          session,
		RawRequest:       session.RawRequestBody,
		SanitizedRequest: session.SanitizedRequestBody,
		RawResponse:      rawResp,
		InputText:        session.InputText,
		OutputText:       outputText,
		ActualModel:      actualModel,
		ChannelID:        channelID,
		AttemptedChans:   attChans,
		PromptTokens:     promptTokens,
		CompletionTokens: completionTokens,
		Quota:            quota,
		LatencyMs:        latencyMs,
		IsBlocked:        isBlocked || apiErr != nil,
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
