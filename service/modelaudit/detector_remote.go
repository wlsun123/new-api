package modelaudit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
)

const (
	defaultSyncRemoteTimeout  = 150 * time.Millisecond
	defaultAsyncRemoteTimeout = 5 * time.Second
)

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
	if !cfg.AllowPrivateIP {
		if err := service.ValidateSSRFProtectedFetchURL(endpoint); err != nil {
			return nil, fmt.Errorf("remote detector url rejected: %w", err)
		}
	}

	timeout := defaultSyncRemoteTimeout
	if isAsync {
		timeout = defaultAsyncRemoteTimeout
	}
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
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
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("remote detector returned status %d", resp.StatusCode)
	}

	return parseRemoteResponse(rule, respBytes)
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
