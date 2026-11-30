package modelaudit

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/bytedance/gopkg/util/gopool"
	"github.com/go-redis/redis/v8"
)

const (
	defaultAsyncQueueCapacity = 2048
	defaultAsyncWorkerCount   = 4
	maxPayloadSideBytes       = 32 << 10  // 32 KiB per side for backpressure safety
	maxTaskTextBytes          = 256 << 10 // async moderation still needs bounded prompt text
	// Remote moderation/sidecar request bodies are bounded independently: a
	// 512 KiB combined prompt+reply exceeds most provider limits and wastes
	// bandwidth on text that the detector will never finish scanning.
	maxAsyncModerationTextBytes = 64 << 10
	snippetMaxRunes             = 256
	redisStreamKey              = "new-api:model_audit:stream"
	redisStreamGroup            = "model_audit_workers"
	redisStreamDLQKey           = "new-api:model_audit:dlq"
	redisStreamMaxLenApprox     = 10000
	maxRedisTaskBytes           = 512 << 10
	maxRedisDeliveryAttempts    = 5
	redisPendingMinIdle         = 60 * time.Second
	redisPendingSweepEvery      = 30 * time.Second
)

type AsyncAuditTask struct {
	Session            *AuditSession
	RawRequest         []byte
	SanitizedRequest   []byte
	RequestContentType string
	RawResponse        []byte
	InputText          string
	OutputText         string
	ActualModel        string
	ChannelID          int
	AttemptedChans     []int
	PromptTokens       int
	CompletionTokens   int
	Quota              int
	LatencyMs          int
	IsBlocked          bool
	RequestTruncated   bool
	ResponseTruncated  bool
}

type AsyncQueueStats struct {
	Enqueued int64 `json:"enqueued"`
	Dropped  int64 `json:"dropped"`
	Written  int64 `json:"written"`
	Failed   int64 `json:"failed"`
	Pending  int   `json:"pending"`
	Capacity int   `json:"capacity"`
}

// AsyncQueue provides bounded, non-blocking asynchronous auditing and LOG_DB persistence.
// Supports in-memory channel or optional Redis Stream (MODEL_AUDIT_QUEUE_BACKEND=redis_stream).
type AsyncQueue struct {
	ch         chan AsyncAuditTask
	once       sync.Once
	streamOnce sync.Once
	useRedis   bool
	enqueued   atomic.Int64
	dropped    atomic.Int64
	written    atomic.Int64
	failed     atomic.Int64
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
		ch:       make(chan AsyncAuditTask, capacity),
		useRedis: strings.EqualFold(strings.TrimSpace(os.Getenv("MODEL_AUDIT_QUEUE_BACKEND")), "redis_stream"),
	}
}

func (q *AsyncQueue) Backend() string {
	if q.useRedis && common.RedisEnabled && common.RDB != nil {
		return "redis_stream"
	}
	return "memory"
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
	if q.useRedis && common.RedisEnabled && common.RDB != nil {
		q.streamOnce.Do(func() {
			gopool.Go(func() {
				q.runRedisStreamConsumer()
			})
			gopool.Go(func() {
				q.runRedisPendingReclaimer()
			})
		})
	}
}

func (q *AsyncQueue) Stats() AsyncQueueStats {
	pending := len(q.ch)
	if q.Backend() == "redis_stream" && common.RDB != nil {
		if xlen, err := common.RDB.XLen(context.Background(), redisStreamKey).Result(); err == nil {
			pending += int(xlen)
		}
	}
	return AsyncQueueStats{
		Enqueued: q.enqueued.Load(),
		Dropped:  q.dropped.Load(),
		Written:  q.written.Load(),
		Failed:   q.failed.Load(),
		Pending:  pending,
		Capacity: cap(q.ch),
	}
}

// Enqueue submits an audit task without blocking the relay hot path.
// On queue saturation it drops the event and increments the drop counter.
func (q *AsyncQueue) Enqueue(task AsyncAuditTask) bool {
	q.StartWorkers(defaultAsyncWorkerCount)
	if len(task.RawRequest) > maxPayloadSideBytes || len(task.SanitizedRequest) > maxPayloadSideBytes {
		task.RequestTruncated = true
	}
	if len(task.RawResponse) > maxPayloadSideBytes {
		task.ResponseTruncated = true
	}
	task.RawRequest = truncateBytes(task.RawRequest, maxPayloadSideBytes)
	task.SanitizedRequest = truncateBytes(task.SanitizedRequest, maxPayloadSideBytes)
	task.RawResponse = truncateBytes(task.RawResponse, maxPayloadSideBytes)

	if q.Backend() == "redis_stream" {
		if encoded, err := common.Marshal(task); err == nil {
			if len(encoded) > maxRedisTaskBytes {
				common.SysError(common.LogText("model audit task exceeds redis stream size limit (%d bytes), using memory queue", len(encoded)))
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				err = common.RDB.XAdd(ctx, &redis.XAddArgs{
					Stream: redisStreamKey,
					MaxLen: redisStreamMaxLenApprox,
					Approx: true,
					Values: map[string]any{"task": string(encoded)},
				}).Err()
				cancel()
				if err == nil {
					q.enqueued.Add(1)
					return true
				}
			}
		}
	}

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
		if err := q.ProcessTask(context.Background(), task); err != nil {
			q.failed.Add(1)
			common.SysError(common.LogText("model audit async task failed: %v", err))
		}
	}
}

func (q *AsyncQueue) runRedisStreamConsumer() {
	ctx := context.Background()
	consumerName := common.NodeName
	if consumerName == "" {
		consumerName = "worker-" + common.GetUUID()
	}
	_ = common.RDB.XGroupCreateMkStream(ctx, redisStreamKey, redisStreamGroup, "$").Err()
	for {
		streams, err := common.RDB.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    redisStreamGroup,
			Consumer: consumerName,
			Streams:  []string{redisStreamKey, ">"},
			Count:    16,
			Block:    2 * time.Second,
		}).Result()
		if err != nil {
			if err == redis.Nil {
				continue
			}
			time.Sleep(time.Second)
			continue
		}
		for _, stream := range streams {
			for _, msg := range stream.Messages {
				if !q.handleStreamMessage(ctx, msg) {
					continue
				}
				_ = common.RDB.XAck(ctx, redisStreamKey, redisStreamGroup, msg.ID).Err()
			}
		}
	}
}

// handleStreamMessage processes one Redis stream entry. It returns true when
// the entry may be acknowledged: either it was persisted or it is malformed
// beyond recovery. Persistence failures leave the entry pending for reclaim.
func (q *AsyncQueue) handleStreamMessage(ctx context.Context, msg redis.XMessage) bool {
	raw, ok := msg.Values["task"].(string)
	if !ok {
		q.failed.Add(1)
		common.SysError(common.LogText("model audit stream message %s has no task payload; acknowledging as poison", msg.ID))
		return true
	}
	var task AsyncAuditTask
	if err := common.UnmarshalJsonStr(raw, &task); err != nil {
		q.failed.Add(1)
		common.SysError(common.LogText("model audit stream message %s is malformed (%v); acknowledging as poison", msg.ID, err))
		return true
	}
	if err := q.ProcessTask(ctx, task); err != nil {
		q.failed.Add(1)
		common.SysError(common.LogText("model audit stream task %s failed and stays pending: %v", msg.ID, err))
		return false
	}
	return true
}

// runRedisPendingReclaimer claims messages abandoned by dead consumers and
// moves poison messages that exceed the delivery cap to a dead-letter stream.
func (q *AsyncQueue) runRedisPendingReclaimer() {
	consumerName := common.NodeName
	if consumerName == "" {
		consumerName = "worker-" + common.GetUUID()
	}
	consumerName += "-reclaim"
	ticker := time.NewTicker(redisPendingSweepEvery)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		pendings, err := common.RDB.XPendingExt(ctx, &redis.XPendingExtArgs{
			Stream: redisStreamKey,
			Group:  redisStreamGroup,
			Start:  "-",
			End:    "+",
			Count:  64,
			Idle:   redisPendingMinIdle,
		}).Result()
		if err != nil {
			cancel()
			if err != redis.Nil && !strings.Contains(err.Error(), "NOGROUP") {
				common.SysError(common.LogText("model audit pending reclaim failed: %v", err))
			}
			continue
		}
		for _, pending := range pendings {
			if pending.RetryCount > maxRedisDeliveryAttempts {
				q.deadLetterStreamMessage(ctx, pending.ID)
				continue
			}
			claimed, claimErr := common.RDB.XClaim(ctx, &redis.XClaimArgs{
				Stream:   redisStreamKey,
				Group:    redisStreamGroup,
				Consumer: consumerName,
				MinIdle:  redisPendingMinIdle,
				Messages: []string{pending.ID},
			}).Result()
			if claimErr != nil || len(claimed) == 0 {
				continue
			}
			if q.handleStreamMessage(ctx, claimed[0]) {
				_ = common.RDB.XAck(ctx, redisStreamKey, redisStreamGroup, pending.ID).Err()
			}
		}
		cancel()
	}
}

func (q *AsyncQueue) deadLetterStreamMessage(ctx context.Context, messageID string) {
	msgs, err := common.RDB.XRange(ctx, redisStreamKey, messageID, messageID).Result()
	if err == nil && len(msgs) > 0 {
		values := map[string]any{"source_id": messageID}
		if task, ok := msgs[0].Values["task"]; ok {
			values["task"] = task
		}
		if dlqErr := common.RDB.XAdd(ctx, &redis.XAddArgs{
			Stream: redisStreamDLQKey,
			MaxLen: redisStreamMaxLenApprox,
			Approx: true,
			Values: values,
		}).Err(); dlqErr != nil {
			common.SysError(common.LogText("model audit dead-letter write failed for %s: %v", messageID, dlqErr))
			return
		}
	}
	_ = common.RDB.XAck(ctx, redisStreamKey, redisStreamGroup, messageID).Err()
	q.failed.Add(1)
	common.SysError(common.LogText("model audit stream message %s moved to dead-letter after %d attempts", messageID, maxRedisDeliveryAttempts))
}

// ProcessTask executes async moderation, behavior checks, artifact capture,
// payload encryption, single-write LOG_DB persistence, and alert dispatch.
// It returns an error when persistence fails so Redis consumers can leave the
// entry pending for retry instead of acknowledging and losing the event.
func (q *AsyncQueue) ProcessTask(ctx context.Context, task AsyncAuditTask) error {
	session := task.Session
	if session == nil {
		return nil
	}
	eff := session.Effective
	hits := slices.Clone(session.Hits)
	asyncDecision := "none"

	if eff.AsyncEnabled && !eff.BypassAll {
		asyncDecision = "clean"
		snap := DefaultEngine().Snapshot()
		combinedText := truncateUTF8(strings.TrimSpace(task.InputText+"\n"+task.OutputText), maxAsyncModerationTextBytes)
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
				case "pii":
					_, piiHits := FindPIISpans(combinedText)
					if len(piiHits) == 0 {
						continue
					}
					for i := range piiHits {
						piiHits[i].RuleID = rule.Id
						piiHits[i].RuleName = rule.Name
						piiHits[i].Stage = "async"
						piiHits[i].Action = rule.Action
						piiHits[i].Severity = rule.Severity
					}
					hits = append(hits, piiHits...)
					if severityRank(rule.Severity) >= severityRank("high") || rule.Action == "alert" || rule.Action == "disable_token" {
						asyncDecision = "alert"
					} else if asyncDecision != "alert" {
						asyncDecision = "flag"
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
		return fmt.Errorf("persist model audit event %s: %w", ev.EventId, err)
	}
	q.written.Add(1)
	DispatchAlertsAndActions(ev, hits)
	return nil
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

	settings := model.GetModelAuditSettings()
	var payloadEnc string
	keyVersion := currentCryptoKeyVersion
	if !settings.EncryptStoredData {
		keyVersion = 0
	}
	if shouldCapture && eff.PayloadRetentionMode != model.ModelAuditRetentionSummaryOnly {
		reqPayload := task.SanitizedRequest
		if len(reqPayload) == 0 {
			reqPayload = task.RawRequest
		}
		// Bodies above the queue cap are stored truncated and flagged so a
		// partially valid JSON document is never mistaken for the real one.
		if eff.CaptureAttachments && !task.RequestTruncated {
			reqPayload, _ = CaptureRequestArtifacts(ctx, GetArtifactStore(), session.EventID, session.RequestID, "input", task.RequestContentType, reqPayload, eff.AttachmentMaxMB, settings.ArtifactTTLDays)
		}
		respPayload := task.RawResponse
		if eff.CaptureAttachments && !task.ResponseTruncated && len(respPayload) > 0 {
			respPayload, _ = CaptureBodyArtifacts(ctx, GetArtifactStore(), session.EventID, session.RequestID, "output", respPayload, eff.AttachmentMaxMB, settings.ArtifactTTLDays)
		}
		payloadObj := map[string]any{
			"request_sanitized": string(reqPayload),
			"response":          string(respPayload),
			"hits":              hits,
		}
		if task.RequestTruncated || task.ResponseTruncated {
			payloadObj["truncated"] = true
			payloadObj["truncated_note"] = "body exceeded the async queue cap; attachment capture was skipped"
		}
		if eff.PayloadRetentionMode == model.ModelAuditRetentionEncryptedRaw && len(task.RawRequest) > 0 {
			rawReq := task.RawRequest
			if eff.CaptureAttachments && !task.RequestTruncated {
				rawReq, _ = CaptureRequestArtifacts(ctx, GetArtifactStore(), session.EventID, session.RequestID, "input_raw", task.RequestContentType, rawReq, eff.AttachmentMaxMB, settings.ArtifactTTLDays)
			}
			payloadObj["request_raw"] = string(rawReq)
		}
		if payloadJSON, err := common.Marshal(payloadObj); err == nil {
			if enc, ver, encErr := EncodePayloadString(payloadJSON, settings.EncryptStoredData); encErr == nil {
				payloadEnc = enc
				keyVersion = ver
			} else {
				keyVersion = 0
				common.SysError(common.LogText("failed to encrypt model audit payload for event %s: %v", session.EventID, encErr))
			}
		} else {
			keyVersion = 0
			common.SysError(common.LogText("failed to marshal model audit payload for event %s: %v", session.EventID, err))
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
		HitRulesJson:      MaskHitRulesJSON(hitRulesJSON),
		PromptTokens:      task.PromptTokens,
		CompletionTokens:  task.CompletionTokens,
		Quota:             task.Quota,
		LatencyMs:         task.LatencyMs,
		InputSnippet:      MaskSensitiveText(truncateRunes(task.InputText, snippetMaxRunes)),
		OutputSnippet:     MaskSensitiveText(truncateRunes(task.OutputText, snippetMaxRunes)),
		KeyVersion:        keyVersion,
		PayloadEnc:        payloadEnc,
	}
}

func PersistModelAuditEvent(ev *model.ModelAuditEvent) error {
	if ev == nil || model.LOG_DB == nil {
		return nil
	}
	// Async retries (Redis reclaim, DLQ reprocessing) must not duplicate rows.
	// ClickHouse MergeTree has no unique constraint, so guard on the event id.
	// A TTL could eventually merge duplicates, but a retried task can land twice
	// between merges and double-count in overview queries. The check is
	// best-effort (a concurrent retry can still race); it removes the common
	// at-least-once duplicate without requiring FINAL on every read.
	if eventID := strings.TrimSpace(ev.EventId); eventID != "" {
		var existing int64
		if err := model.LOG_DB.Model(&model.ModelAuditEvent{}).
			Where("event_id = ?", eventID).
			Count(&existing).Error; err == nil && existing > 0 {
			return nil
		}
	}
	return model.LOG_DB.Create(ev).Error
}

func truncateBytes(data []byte, limit int) []byte {
	if limit <= 0 || len(data) <= limit {
		return data
	}
	out := make([]byte, limit)
	copy(out, data[:limit])
	return out
}

func truncateUTF8(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}
