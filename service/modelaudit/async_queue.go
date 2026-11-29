package modelaudit

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/bytedance/gopkg/util/gopool"
)

const (
	defaultAsyncQueueCapacity = 2048
	defaultAsyncWorkerCount   = 4
	maxPayloadSideBytes       = 32 << 10 // 32 KiB per side for backpressure safety
	snippetMaxRunes           = 256
)

type AsyncAuditTask struct {
	Session          *AuditSession
	RawRequest       []byte
	SanitizedRequest []byte
	RawResponse      []byte
	InputText        string
	OutputText       string
	ActualModel      string
	ChannelID        int
	AttemptedChans   []int
	PromptTokens     int
	CompletionTokens int
	Quota            int
	LatencyMs        int
	IsBlocked        bool
}

type AsyncQueueStats struct {
	Enqueued int64 `json:"enqueued"`
	Dropped  int64 `json:"dropped"`
	Written  int64 `json:"written"`
	Pending  int   `json:"pending"`
	Capacity int   `json:"capacity"`
}

// AsyncQueue provides bounded, non-blocking asynchronous auditing and LOG_DB persistence.
type AsyncQueue struct {
	ch       chan AsyncAuditTask
	once     sync.Once
	enqueued atomic.Int64
	dropped  atomic.Int64
	written  atomic.Int64
}

var defaultAsyncQueue = NewAsyncQueue(defaultAsyncQueueCapacity)

func DefaultAsyncQueue() *AsyncQueue {
	return defaultAsyncQueue
}

func NewAsyncQueue(capacity int) *AsyncQueue {
	if capacity <= 0 {
		capacity = defaultAsyncQueueCapacity
	}
	return &AsyncQueue{
		ch: make(chan AsyncAuditTask, capacity),
	}
}

func (q *AsyncQueue) StartWorkers(workers int) {
	q.once.Do(func() {
		if workers <= 0 {
			workers = defaultAsyncWorkerCount
		}
		for range workers {
			gopool.Go(func() {
				q.runWorker()
			})
		}
	})
}

func (q *AsyncQueue) Stats() AsyncQueueStats {
	return AsyncQueueStats{
		Enqueued: q.enqueued.Load(),
		Dropped:  q.dropped.Load(),
		Written:  q.written.Load(),
		Pending:  len(q.ch),
		Capacity: cap(q.ch),
	}
}

// Enqueue submits an audit task without blocking the relay hot path.
// On queue saturation it drops the event and increments the drop counter.
func (q *AsyncQueue) Enqueue(task AsyncAuditTask) bool {
	q.StartWorkers(defaultAsyncWorkerCount)
	task.RawRequest = truncateBytes(task.RawRequest, maxPayloadSideBytes)
	task.SanitizedRequest = truncateBytes(task.SanitizedRequest, maxPayloadSideBytes)
	task.RawResponse = truncateBytes(task.RawResponse, maxPayloadSideBytes)
	select {
	case q.ch <- task:
		q.enqueued.Add(1)
		return true
	default:
		q.dropped.Add(1)
		return false
	}
}

func (q *AsyncQueue) runWorker() {
	for task := range q.ch {
		q.ProcessTask(context.Background(), task)
	}
}

// ProcessTask executes async moderation, behavior checks, artifact capture,
// payload encryption, single-write LOG_DB persistence, and alert dispatch.
func (q *AsyncQueue) ProcessTask(ctx context.Context, task AsyncAuditTask) {
	session := task.Session
	if session == nil {
		return
	}
	eff := session.Effective
	hits := slices.Clone(session.Hits)
	asyncDecision := "none"

	if eff.AsyncEnabled && !eff.BypassAll {
		asyncDecision = "clean"
		snap := DefaultEngine().Snapshot()
		combinedText := strings.TrimSpace(task.InputText + "\n" + task.OutputText)
		for _, pid := range eff.MatchedPolicyIDs {
			for _, rule := range snap.rulesByPolicy[pid] {
				if rule.Stage != "async" {
					continue
				}
				switch rule.DetectorType {
				case "openai_mod", "webhook_mod":
					res, err := EvaluateRemote(ctx, rule, combinedText, true)
					if err != nil {
						asyncDecision = "flag"
						continue
					}
					if res != nil && res.Flagged {
						hits = append(hits, DryRunHit{
							RuleID:   rule.Id,
							RuleName: rule.Name,
							Stage:    "async",
							Category: res.Category,
							Action:   rule.Action,
							Severity: res.Severity,
							Matched:  res.Reason,
						})
						if severityRank(res.Severity) >= severityRank("high") || rule.Action == "alert" || rule.Action == "disable_token" {
							asyncDecision = "alert"
						} else if asyncDecision != "alert" {
							asyncDecision = "flag"
						}
					}
				default:
					if matched := matchCompiledRule(rule, combinedText, snap.compiledWordlists); matched != "" {
						hits = append(hits, DryRunHit{
							RuleID:   rule.Id,
							RuleName: rule.Name,
							Stage:    "async",
							Category: rule.Category,
							Action:   rule.Action,
							Severity: rule.Severity,
							Matched:  matched,
						})
						if severityRank(rule.Severity) >= severityRank("high") || rule.Action == "alert" || rule.Action == "disable_token" {
							asyncDecision = "alert"
						} else if asyncDecision != "alert" {
							asyncDecision = "flag"
						}
					}
				}
			}
		}
	}

	behHits := EvaluateBehaviorPostSettlement(session, task.PromptTokens, task.CompletionTokens, task.Quota, task.IsBlocked)
	if len(behHits) > 0 {
		hits = append(hits, behHits...)
		if asyncDecision == "none" || asyncDecision == "clean" {
			asyncDecision = "alert"
		}
	}

	ev := BuildModelAuditEvent(ctx, task, hits, asyncDecision)
	if err := PersistModelAuditEvent(ev); err != nil {
		common.SysError(common.LogText("failed to persist model audit event %s: %v", ev.EventId, err))
		return
	}
	q.written.Add(1)
	DispatchAlertsAndActions(ev, hits)
}

func BuildModelAuditEvent(ctx context.Context, task AsyncAuditTask, hits []DryRunHit, asyncDecision string) *model.ModelAuditEvent {
	session := task.Session
	eff := session.Effective

	syncDecision := session.SyncDecision
	if syncDecision == "" {
		syncDecision = "allow"
		if eff.BypassAll {
			syncDecision = "bypass"
		}
	}

	riskLevel := "none"
	var cats []string
	for _, h := range hits {
		if severityRank(h.Severity) > severityRank(riskLevel) {
			riskLevel = h.Severity
		}
		if h.Category != "" && !slices.Contains(cats, h.Category) {
			cats = append(cats, h.Category)
		}
	}

	var hitRulesJSON string
	if len(hits) > 0 {
		if encoded, err := common.Marshal(hits); err == nil {
			hitRulesJSON = string(encoded)
		}
	}

	var attChans []string
	for _, ch := range task.AttemptedChans {
		attChans = append(attChans, fmt.Sprintf("%d", ch))
	}

	shouldCapture := !eff.BypassAll && (eff.CaptureMode == model.ModelAuditCaptureFullTraffic ||
		(eff.CaptureMode == model.ModelAuditCaptureRuleMatched && len(hits) > 0))

	var payloadEnc string
	keyVersion := currentCryptoKeyVersion
	if shouldCapture && eff.PayloadRetentionMode != model.ModelAuditRetentionSummaryOnly {
		reqPayload := task.SanitizedRequest
		if len(reqPayload) == 0 {
			reqPayload = task.RawRequest
		}
		if eff.CaptureAttachments {
			reqPayload, _ = CaptureBodyArtifacts(ctx, GetArtifactStore(), session.EventID, session.RequestID, "input", reqPayload, eff.AttachmentMaxMB, defaultArtifactTTLDays)
		}
		payloadObj := map[string]any{
			"request_sanitized": string(reqPayload),
			"response":          string(task.RawResponse),
		}
		if eff.PayloadRetentionMode == model.ModelAuditRetentionEncryptedRaw && len(task.RawRequest) > 0 {
			rawReq := task.RawRequest
			if eff.CaptureAttachments {
				rawReq, _ = CaptureBodyArtifacts(ctx, GetArtifactStore(), session.EventID, session.RequestID, "input_raw", rawReq, eff.AttachmentMaxMB, defaultArtifactTTLDays)
			}
			payloadObj["request_raw"] = string(rawReq)
		}
		if payloadJSON, err := common.Marshal(payloadObj); err == nil {
			if enc, ver, encErr := EncryptPayloadString(payloadJSON); encErr == nil {
				payloadEnc = enc
				keyVersion = ver
			}
		}
	}

	createdAt := session.StartedAt.Unix()
	if createdAt <= 0 {
		createdAt = time.Now().Unix()
	}

	return &model.ModelAuditEvent{
		EventId:           session.EventID,
		RequestId:         session.RequestID,
		CreatedAt:         createdAt,
		UserId:            session.Subject.UserID,
		Username:          session.Username,
		TokenId:           session.Subject.TokenID,
		GroupName:         eff.EffectiveGroupKey,
		AuditDepartment:   session.Subject.AuditDepartment,
		ModelName:         session.Subject.ModelName,
		ActualModel:       task.ActualModel,
		ChannelId:         task.ChannelID,
		AttemptedChannels: strings.Join(attChans, ","),
		ClientIp:          session.ClientIP,
		PolicyId:          eff.WinningPolicyID,
		SyncDecision:      syncDecision,
		AsyncDecision:     asyncDecision,
		RiskLevel:         riskLevel,
		HitCategories:     strings.Join(cats, ","),
		HitRulesJson:      hitRulesJSON,
		PromptTokens:      task.PromptTokens,
		CompletionTokens:  task.CompletionTokens,
		Quota:             task.Quota,
		LatencyMs:         task.LatencyMs,
		InputSnippet:      truncateRunes(task.InputText, snippetMaxRunes),
		OutputSnippet:     truncateRunes(task.OutputText, snippetMaxRunes),
		KeyVersion:        keyVersion,
		PayloadEnc:        payloadEnc,
	}
}

func PersistModelAuditEvent(ev *model.ModelAuditEvent) error {
	if ev == nil || model.LOG_DB == nil {
		return nil
	}
	return model.LOG_DB.Create(ev).Error
}

func truncateBytes(b []byte, limit int) []byte {
	if len(b) <= limit {
		return b
	}
	return b[:limit]
}

func truncateRunes(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes]) + "..."
}
