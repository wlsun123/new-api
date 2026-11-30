package modelaudit

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/tidwall/gjson"
)

type BehaviorRuleConfig struct {
	AllowedModels     []string `json:"allowed_models,omitempty"`
	DeniedModels      []string `json:"denied_models,omitempty"`
	AllowedChannels   []int    `json:"allowed_channels,omitempty"`
	MaxTokensLimit    int      `json:"max_tokens_limit,omitempty"`
	ForbiddenParams   []string `json:"forbidden_params,omitempty"`
	ForbiddenTools    []string `json:"forbidden_tools,omitempty"`
	AllowedCIDRs      []string `json:"allowed_cidrs,omitempty"`
	WindowSeconds     int      `json:"window_seconds,omitempty"`
	MaxRequests       int      `json:"max_requests,omitempty"`
	MaxBlocksInWindow int      `json:"max_blocks_in_window,omitempty"`
	MaxUniqueIPs      int      `json:"max_unique_ips,omitempty"`
	MaxTokensInWindow int      `json:"max_tokens_in_window,omitempty"`
	MaxQuotaInWindow  int      `json:"max_quota_in_window,omitempty"`
}

// memorySlidingWindow provides single-node behavior counting when Redis is disabled.
type memorySlidingWindow struct {
	mu        sync.Mutex
	counters  map[string]*windowBucket
	lastSweep int64
}

type windowBucket struct {
	slots     map[int64]int64
	sum       int64
	values    map[string]int64
	expiresAt int64
}

const (
	behaviorWindowBuckets  = 6
	behaviorWindowSweepSec = 30
)

var defaultBehaviorWindow = &memorySlidingWindow{
	counters: make(map[string]*windowBucket),
}

func (w *memorySlidingWindow) incrAndCount(key string, now int64, windowSec int, delta int64) int64 {
	if windowSec <= 0 {
		windowSec = 60
	}
	if delta < 1 {
		delta = 1
	}
	bucketSec := int64(max(1, windowSec/behaviorWindowBuckets))
	current := now / bucketSec
	cutoff := (now - int64(windowSec)) / bucketSec

	w.mu.Lock()
	defer w.mu.Unlock()
	w.sweepLocked(now)
	b := w.counters[key]
	if b == nil {
		b = &windowBucket{slots: make(map[int64]int64)}
		w.counters[key] = b
	}
	if b.slots == nil {
		b.slots = make(map[int64]int64)
	}
	for slot, value := range b.slots {
		if slot < cutoff {
			b.sum -= value
			delete(b.slots, slot)
		}
	}
	b.slots[current] += delta
	b.sum += delta
	b.expiresAt = now + int64(windowSec) + bucketSec
	return b.sum
}

func (w *memorySlidingWindow) addUnique(key, member string, now int64, windowSec int) int64 {
	if windowSec <= 0 {
		windowSec = 60
	}
	cutoff := now - int64(windowSec)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sweepLocked(now)
	b := w.counters[key]
	if b == nil {
		b = &windowBucket{values: make(map[string]int64)}
		w.counters[key] = b
	}
	if b.values == nil {
		b.values = make(map[string]int64)
	}
	for k, ts := range b.values {
		if ts < cutoff {
			delete(b.values, k)
		}
	}
	b.values[member] = now
	b.expiresAt = now + int64(windowSec)
	return int64(len(b.values))
}

func (w *memorySlidingWindow) sweepLocked(now int64) {
	if w.lastSweep > 0 && now-w.lastSweep < behaviorWindowSweepSec {
		return
	}
	w.lastSweep = now
	for key, bucket := range w.counters {
		if bucket.expiresAt <= now {
			delete(w.counters, key)
		}
	}
}

// EvaluateBehaviorIngress checks permission boundaries and burst rate/IP anomalies at ingress.
func EvaluateBehaviorIngress(session *AuditSession, rawBody []byte) ([]DryRunHit, bool) {
	if session == nil || session.Effective.BypassAll || !session.Effective.BehaviorEnabled {
		return nil, false
	}
	snap := DefaultEngine().Snapshot()
	var hits []DryRunHit
	blocked := false
	now := session.StartedAt.Unix()
	if now <= 0 {
		now = time.Now().Unix()
	}

	for _, pid := range session.Effective.MatchedPolicyIDs {
		for _, rule := range snap.rulesByPolicy[pid] {
			if rule.Category != "permission" && rule.Stage != "behavior" && rule.DetectorType != "redis_window" {
				continue
			}
			var cfg BehaviorRuleConfig
			if strings.TrimSpace(rule.ConfigJson) != "" {
				if err := common.UnmarshalJsonStr(rule.ConfigJson, &cfg); err != nil {
					continue
				}
			}

			reason := checkPermissionConfig(cfg, session, rawBody)
			if reason == "" {
				reason = checkSlidingWindowConfig(cfg, session, now, false, rule.Id)
			}
			if reason == "" {
				continue
			}
			hits = append(hits, DryRunHit{
				RuleID:   rule.Id,
				RuleName: rule.Name,
				Stage:    rule.Stage,
				Category: rule.Category,
				Action:   rule.Action,
				Severity: rule.Severity,
				Matched:  reason,
			})
			if rule.Action == "block" && !session.Effective.AuditOnly {
				blocked = true
			}
		}
	}
	return hits, blocked
}

func checkPermissionConfig(cfg BehaviorRuleConfig, session *AuditSession, rawBody []byte) string {
	modelName := strings.TrimSpace(session.Subject.ModelName)
	if len(cfg.AllowedModels) > 0 && modelName != "" {
		if !slices.ContainsFunc(cfg.AllowedModels, func(p string) bool { return matchModelPattern(p, modelName) }) {
			return "model_not_allowed:" + modelName
		}
	}
	if len(cfg.DeniedModels) > 0 && modelName != "" {
		if slices.ContainsFunc(cfg.DeniedModels, func(p string) bool { return matchModelPattern(p, modelName) }) {
			return "model_denied:" + modelName
		}
	}
	if len(cfg.AllowedCIDRs) > 0 && session.ClientIP != "" {
		ip := net.ParseIP(session.ClientIP)
		if ip == nil || !ipInCIDRs(ip, cfg.AllowedCIDRs) {
			return "ip_not_allowed:" + session.ClientIP
		}
	}
	if len(cfg.AllowedChannels) > 0 && session.Subject.ChannelID > 0 {
		if !slices.Contains(cfg.AllowedChannels, session.Subject.ChannelID) {
			return fmt.Sprintf("channel_not_allowed:%d", session.Subject.ChannelID)
		}
	}
	if len(rawBody) > 0 && gjson.ValidBytes(rawBody) {
		parsed := gjson.ParseBytes(rawBody)
		if cfg.MaxTokensLimit > 0 {
			for _, field := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
				if v := parsed.Get(field); v.Exists() && int(v.Int()) > cfg.MaxTokensLimit {
					return fmt.Sprintf("%s_exceeded:%d>%d", field, v.Int(), cfg.MaxTokensLimit)
				}
			}
		}
		for _, param := range cfg.ForbiddenParams {
			if param = strings.TrimSpace(param); param != "" && parsed.Get(param).Exists() {
				return "forbidden_param:" + param
			}
		}
		if len(cfg.ForbiddenTools) > 0 {
			for _, tool := range parsed.Get("tools").Array() {
				toolName := strings.TrimSpace(tool.Get("function.name").Str)
				if toolName == "" {
					toolName = strings.TrimSpace(tool.Get("name").Str)
				}
				if toolName != "" && slices.ContainsFunc(cfg.ForbiddenTools, func(ft string) bool { return strings.EqualFold(strings.TrimSpace(ft), toolName) }) {
					return "forbidden_tool:" + toolName
				}
			}
		}
	}
	return ""
}

func checkSlidingWindowConfig(cfg BehaviorRuleConfig, session *AuditSession, now int64, isBlockEvent bool, ruleID int) string {
	winSec := cfg.WindowSeconds
	if winSec <= 0 {
		winSec = 60
	}
	subjectKey := fmt.Sprintf("u%d:t%d:r%d", session.Subject.UserID, session.Subject.TokenID, ruleID)
	if cfg.MaxRequests > 0 {
		count := recordWindowCount(fmt.Sprintf("model_audit:req:%s", subjectKey), now, winSec, 1)
		if count > int64(cfg.MaxRequests) {
			return fmt.Sprintf("request_burst:%d>%d", count, cfg.MaxRequests)
		}
	}
	if cfg.MaxUniqueIPs > 0 && session.ClientIP != "" {
		ips := recordWindowUnique(fmt.Sprintf("model_audit:ips:%s", subjectKey), session.ClientIP, now, winSec)
		if ips > int64(cfg.MaxUniqueIPs) {
			return fmt.Sprintf("multi_ip_abuse:%d>%d", ips, cfg.MaxUniqueIPs)
		}
	}
	if isBlockEvent && cfg.MaxBlocksInWindow > 0 {
		blocks := recordWindowCount(fmt.Sprintf("model_audit:blk:%s", subjectKey), now, winSec, 1)
		if blocks >= int64(cfg.MaxBlocksInWindow) {
			return fmt.Sprintf("repeated_blocks:%d>=%d", blocks, cfg.MaxBlocksInWindow)
		}
	}
	return ""
}

// EvaluateBehaviorPostSettlement runs post-request anomaly checks (cost/token spikes, channel violations & repeat blocks).
func EvaluateBehaviorPostSettlement(session *AuditSession, promptTokens, completionTokens, quota int, isBlocked bool) []DryRunHit {
	if session == nil || session.Effective.BypassAll || !session.Effective.BehaviorEnabled {
		return nil
	}
	snap := DefaultEngine().Snapshot()
	var hits []DryRunHit
	now := time.Now().Unix()
	subjectKey := fmt.Sprintf("u%d:t%d", session.Subject.UserID, session.Subject.TokenID)

	for _, pid := range session.Effective.MatchedPolicyIDs {
		for _, rule := range snap.rulesByPolicy[pid] {
			if rule.Stage != "behavior" && rule.DetectorType != "redis_window" {
				continue
			}
			var cfg BehaviorRuleConfig
			if strings.TrimSpace(rule.ConfigJson) != "" {
				if err := common.UnmarshalJsonStr(rule.ConfigJson, &cfg); err != nil {
					continue
				}
			}
			winSec := cfg.WindowSeconds
			if winSec <= 0 {
				winSec = 60
			}
			var matched string
			if len(cfg.AllowedChannels) > 0 && session.Subject.ChannelID > 0 {
				if !slices.Contains(cfg.AllowedChannels, session.Subject.ChannelID) {
					matched = fmt.Sprintf("channel_not_allowed:%d", session.Subject.ChannelID)
				}
			}
			if matched == "" && isBlocked && cfg.MaxBlocksInWindow > 0 {
				matched = checkSlidingWindowConfig(cfg, session, now, true, rule.Id)
			}
			ruleKey := fmt.Sprintf("%s:r%d", subjectKey, rule.Id)
			if matched == "" && cfg.MaxTokensInWindow > 0 && promptTokens+completionTokens > 0 {
				total := recordWindowSum(fmt.Sprintf("model_audit:tok:%s", ruleKey), winSec, int64(promptTokens+completionTokens))
				if total > int64(cfg.MaxTokensInWindow) {
					matched = fmt.Sprintf("token_spike:%d>%d", total, cfg.MaxTokensInWindow)
				}
			}
			if matched == "" && cfg.MaxQuotaInWindow > 0 && quota > 0 {
				total := recordWindowSum(fmt.Sprintf("model_audit:quota:%s", ruleKey), winSec, int64(quota))
				if total > int64(cfg.MaxQuotaInWindow) {
					matched = fmt.Sprintf("cost_spike:%d>%d", total, cfg.MaxQuotaInWindow)
				}
			}
			if matched != "" {
				hits = append(hits, DryRunHit{
					RuleID:   rule.Id,
					RuleName: rule.Name,
					Stage:    "behavior",
					Category: rule.Category,
					Action:   rule.Action,
					Severity: rule.Severity,
					Matched:  matched,
				})
			}
		}
	}
	return hits
}

const behaviorWindowLua = `
local bucket = ARGV[1]
local delta = tonumber(ARGV[2])
redis.call('HINCRBY', KEYS[1], bucket, delta)
local cutoff = tonumber(bucket) - tonumber(ARGV[3]) + 1
local sum = 0
local entries = redis.call('HGETALL', KEYS[1])
for i = 1, #entries, 2 do
	local b = tonumber(entries[i])
	if b < cutoff then
		redis.call('HDEL', KEYS[1], entries[i])
	else
		sum = sum + tonumber(entries[i + 1])
	end
end
redis.call('EXPIRE', KEYS[1], ARGV[4])
return sum
`

const behaviorUniqueLua = `
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[3])
redis.call('EXPIRE', KEYS[1], ARGV[4])
return redis.call('ZCARD', KEYS[1])
`

func recordWindowCount(key string, now int64, windowSec int, delta int64) int64 {
	return recordWindowValue(key, now, windowSec, delta)
}

func recordWindowSum(key string, windowSec int, delta int64) int64 {
	return recordWindowValue(key, time.Now().Unix(), windowSec, delta)
}

func recordWindowValue(key string, now int64, windowSec int, delta int64) int64 {
	if windowSec <= 0 {
		windowSec = 60
	}
	if delta < 0 {
		delta = 0
	}
	if common.RedisEnabled && common.RDB != nil {
		bucketSec := int64(max(1, windowSec/behaviorWindowBuckets))
		buckets := (windowSec + int(bucketSec) - 1) / int(bucketSec)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		value, err := common.RDB.Eval(ctx, behaviorWindowLua, []string{key},
			now/bucketSec, delta, buckets, int64(windowSec)+bucketSec).Int64()
		cancel()
		if err == nil {
			return value
		}
	}
	return defaultBehaviorWindow.incrAndCount(key, now, windowSec, delta)
}

func recordWindowUnique(key, member string, now int64, windowSec int) int64 {
	if windowSec <= 0 {
		windowSec = 60
	}
	if common.RedisEnabled && common.RDB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		value, err := common.RDB.Eval(ctx, behaviorUniqueLua, []string{key},
			now-int64(windowSec), now, member, windowSec).Int64()
		cancel()
		if err == nil {
			return value
		}
	}
	return defaultBehaviorWindow.addUnique(key, member, now, windowSec)
}

func ipInCIDRs(ip net.IP, cidrs []string) bool {
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(raw); err == nil {
			if ipNet.Contains(ip) {
				return true
			}
		} else if parsed := net.ParseIP(raw); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}
