package modelaudit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
)

const (
	defaultSyncRemoteTimeout  = 150 * time.Millisecond
	defaultAsyncRemoteTimeout = 5 * time.Second
	maxSyncRemoteTimeout      = time.Second
	maxAsyncRemoteTimeout     = 15 * time.Second
	minRemoteTimeout          = 10 * time.Millisecond
)

func remoteDetectorTimeout(cfgTimeoutMs int, isAsync bool) time.Duration {
	timeout := defaultSyncRemoteTimeout
	maxTimeout := maxSyncRemoteTimeout
	if isAsync {
		timeout = defaultAsyncRemoteTimeout
		maxTimeout = maxAsyncRemoteTimeout
	}
	if cfgTimeoutMs > 0 {
		timeout = time.Duration(cfgTimeoutMs) * time.Millisecond
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	if timeout < minRemoteTimeout {
		timeout = minRemoteTimeout
	}
	return timeout
}

func validateRemoteDetectorEndpoint(ctx context.Context, endpoint string, allowPrivate bool) error {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("remote detector endpoint must use http or https")
	}
	host := parsed.Hostname()
	if host == "" {
		return errors.New("remote detector endpoint host is required")
	}
	if !allowPrivate {
		return service.ValidateSSRFProtectedFetchURL(endpoint)
	}
	// allow_private_ip is an explicit opt-in for internal detectors, but cloud
	// metadata and link-local addresses stay blocked.
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		resolved, lookupErr := net.DefaultResolver.LookupIP(lookupCtx, "ip", host)
		if lookupErr != nil {
			return fmt.Errorf("resolve remote detector host: %w", lookupErr)
		}
		ips = resolved
	}
	for _, ip := range ips {
		if isBlockedRemoteDetectorIP(ip) {
			return errors.New("remote detector endpoint resolves to a blocked link-local or metadata address")
		}
	}
	return nil
}

func isBlockedRemoteDetectorIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4.Equal(net.IPv4(100, 100, 100, 200)) {
		// Alibaba Cloud metadata service.
		return true
	}
	return ip.Equal(net.ParseIP("fd00:ec2::254"))
}

type RemoteDetectorConfig struct {
	Endpoint       string `json:"endpoint"`
	APIKey         string `json:"api_key"`
	Model          string `json:"model"`
	TimeoutMs      int    `json:"timeout_ms"`
	AllowPrivateIP bool   `json:"allow_private_ip"`
	SystemPrompt   string `json:"system_prompt"`
}

type RemoteCheckResult struct {
	Flagged    bool
	Category   string
	Severity   string
	Reason     string
	Confidence float64
}

// EvaluateRemote calls an external moderation API (OpenAI-compatible /v1/moderations,
// guard chat model, or generic moderation webhook) with bounded timeout and SSRF guard.
func EvaluateRemote(ctx context.Context, rule model.ModelAuditRule, text string, isAsync bool) (*RemoteCheckResult, error) {
	if strings.TrimSpace(text) == "" {
		return &RemoteCheckResult{}, nil
	}
	var cfg RemoteDetectorConfig
	if strings.TrimSpace(rule.ConfigJson) != "" {
		if err := common.UnmarshalJsonStr(rule.ConfigJson, &cfg); err != nil {
			return nil, fmt.Errorf("invalid remote detector config: %w", err)
		}
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return nil, errors.New("remote detector endpoint is required")
	}
	if err := validateRemoteDetectorEndpoint(ctx, endpoint, cfg.AllowPrivateIP); err != nil {
		return nil, fmt.Errorf("remote detector url rejected: %w", err)
	}

	timeout := remoteDetectorTimeout(cfg.TimeoutMs, isAsync)
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyPayload any
	switch rule.DetectorType {
	case "openai_mod":
		if cfg.Model != "" && strings.Contains(endpoint, "/chat/completions") {
			sysPrompt := cfg.SystemPrompt
			if sysPrompt == "" {
				sysPrompt = `You are a content safety classifier. Reply strictly with JSON: {"flagged": true|false, "category": "...", "reason": "..."}.`
			}
			bodyPayload = map[string]any{
				"model": cfg.Model,
				"messages": []map[string]string{
					{"role": "system", "content": sysPrompt},
					{"role": "user", "content": text},
				},
				"temperature": 0,
			}
		} else {
			reqMap := map[string]any{"input": text}
			if cfg.Model != "" {
				reqMap["model"] = cfg.Model
			}
			bodyPayload = reqMap
		}
	default: // webhook_mod
		bodyPayload = map[string]any{
			"rule_id":   rule.Id,
			"rule_name": rule.Name,
			"stage":     rule.Stage,
			"category":  rule.Category,
			"text":      text,
		}
	}

	encoded, err := common.Marshal(bodyPayload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}

	client := &http.Client{Timeout: timeout}
	if !cfg.AllowPrivateIP {
		client = service.GetSSRFProtectedHTTPClient()
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("remote detector redirected too many times")
			}
			return validateRemoteDetectorEndpoint(ctx, req.URL.String(), true)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		DefaultMetrics().RecordRemoteResult(err)
		return nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		DefaultMetrics().RecordRemoteResult(err)
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		statusErr := fmt.Errorf("remote detector returned status %d", resp.StatusCode)
		DefaultMetrics().RecordRemoteResult(statusErr)
		return nil, statusErr
	}

	res, parseErr := parseRemoteResponse(rule, respBytes)
	DefaultMetrics().RecordRemoteResult(parseErr)
	return res, parseErr
}

func parseRemoteResponse(rule model.ModelAuditRule, respBytes []byte) (*RemoteCheckResult, error) {
	// 1) OpenAI /v1/moderations format: {"results":[{"flagged":true,"categories":{...}}]}
	var modResp struct {
		Flagged  bool    `json:"flagged"`
		Category string  `json:"category"`
		Severity string  `json:"severity"`
		Reason   string  `json:"reason"`
		Score    float64 `json:"score"`
		Results  []struct {
			Flagged    bool            `json:"flagged"`
			Categories map[string]bool `json:"categories"`
		} `json:"results"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := common.Unmarshal(respBytes, &modResp); err != nil {
		return nil, fmt.Errorf("invalid remote detector response: %w", err)
	}
	if len(modResp.Results) > 0 {
		first := modResp.Results[0]
		cat := rule.Category
		for name, hit := range first.Categories {
			if hit {
				cat = name
				break
			}
		}
		return &RemoteCheckResult{
			Flagged:  first.Flagged,
			Category: cat,
			Severity: rule.Severity,
		}, nil
	}
	// 2) Chat guard model response
	if len(modResp.Choices) > 0 {
		content := strings.TrimSpace(modResp.Choices[0].Message.Content)
		var guardOut struct {
			Flagged  bool   `json:"flagged"`
			Category string `json:"category"`
			Reason   string `json:"reason"`
		}
		if err := common.UnmarshalJsonStr(content, &guardOut); err == nil {
			cat := guardOut.Category
			if cat == "" {
				cat = rule.Category
			}
			return &RemoteCheckResult{
				Flagged:  guardOut.Flagged,
				Category: cat,
				Severity: rule.Severity,
				Reason:   guardOut.Reason,
			}, nil
		}
		lower := strings.ToLower(content)
		if strings.HasPrefix(lower, "unsafe") || strings.Contains(lower, "\"flagged\":true") {
			return &RemoteCheckResult{
				Flagged:  true,
				Category: rule.Category,
				Severity: rule.Severity,
				Reason:   content,
			}, nil
		}
	}
	// 3) Direct webhook JSON response
	cat := modResp.Category
	if cat == "" {
		cat = rule.Category
	}
	sev := modResp.Severity
	if sev == "" {
		sev = rule.Severity
	}
	return &RemoteCheckResult{
		Flagged:    modResp.Flagged,
		Category:   cat,
		Severity:   sev,
		Reason:     modResp.Reason,
		Confidence: modResp.Score,
	}, nil
}
