package modelaudit

import (
	"strings"
	"unicode"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
)

const maxMaskedPreviewRunes = 512

// MaskedSecretPlaceholder is returned in place of configured secrets so that
// clients can tell a value exists without receiving it.
const MaskedSecretPlaceholder = "__MASKED__"

var sensitiveConfigKeys = map[string]struct{}{
	"api_key":        {},
	"apikey":         {},
	"access_key":     {},
	"secret_key":     {},
	"secret":         {},
	"token":          {},
	"password":       {},
	"authorization":  {},
	"webhook_secret": {},
	"client_secret":  {},
	"bearer_token":   {},
	"credentials":    {},
}

func isSensitiveConfigKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	if _, ok := sensitiveConfigKeys[normalized]; ok {
		return true
	}
	return strings.HasSuffix(normalized, "_secret") || strings.HasSuffix(normalized, "_password") || strings.HasSuffix(normalized, "_api_key")
}

// MaskSensitiveText keeps the shape of a preview but removes letters and digits,
// so a masked summary cannot leak the prompt, response, or matched secret.
func MaskSensitiveText(text string) string {
	if text == "" {
		return ""
	}
	runes := []rune(text)
	if len(runes) > maxMaskedPreviewRunes {
		runes = runes[:maxMaskedPreviewRunes]
	}
	var b strings.Builder
	b.Grow(len(runes))
	for _, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteByte('*')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// MaskHitRulesJSON removes the matched values while keeping rule metadata.
func MaskHitRulesJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var hits []DryRunHit
	if err := common.UnmarshalJsonStr(raw, &hits); err != nil {
		return ""
	}
	for i := range hits {
		hits[i].Matched = MaskSensitiveText(hits[i].Matched)
	}
	encoded, err := common.Marshal(hits)
	if err != nil {
		return ""
	}
	return string(encoded)
}

// RedactRuleConfigJSON replaces secret config values with a placeholder while
// keeping the rest of the rule configuration readable for editors.
func RedactRuleConfigJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var obj map[string]any
	if err := common.UnmarshalJsonStr(raw, &obj); err != nil {
		return ""
	}
	redactConfigMap(obj)
	encoded, err := common.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func redactConfigMap(obj map[string]any) {
	for key, val := range obj {
		if isSensitiveConfigKey(key) {
			if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
				obj[key] = MaskedSecretPlaceholder
			}
			continue
		}
		switch child := val.(type) {
		case map[string]any:
			redactConfigMap(child)
		case []any:
			for _, item := range child {
				if sub, ok := item.(map[string]any); ok {
					redactConfigMap(sub)
				}
			}
		}
	}
}

// MergeRuleConfigSecrets keeps previously stored secret values when an update
// omits them or echoes the masked placeholder back from the editor.
func MergeRuleConfigSecrets(incoming, existing string) string {
	if strings.TrimSpace(incoming) == "" {
		return existing
	}
	if strings.TrimSpace(existing) == "" {
		return incoming
	}
	var inObj, exObj map[string]any
	if err := common.UnmarshalJsonStr(incoming, &inObj); err != nil {
		return existing
	}
	if err := common.UnmarshalJsonStr(existing, &exObj); err != nil {
		return incoming
	}
	mergeConfigSecretValues(inObj, exObj)
	encoded, err := common.Marshal(inObj)
	if err != nil {
		return existing
	}
	return string(encoded)
}

func mergeConfigSecretValues(inObj, exObj map[string]any) {
	for key, inVal := range inObj {
		if isSensitiveConfigKey(key) {
			inStr, isStr := inVal.(string)
			if !isStr || strings.TrimSpace(inStr) == "" || inStr == MaskedSecretPlaceholder {
				if exVal, ok := exObj[key]; ok {
					inObj[key] = exVal
				} else {
					delete(inObj, key)
				}
			}
			continue
		}
		inChild, inIsMap := inVal.(map[string]any)
		if !inIsMap {
			continue
		}
		if exChild, ok := exObj[key].(map[string]any); ok {
			mergeConfigSecretValues(inChild, exChild)
		}
	}
}

// MaskModelAuditEvent strips raw content from an event returned to a reader
// without payload_read.
func MaskModelAuditEvent(ev *model.ModelAuditEvent) {
	if ev == nil {
		return
	}
	ev.InputSnippet = MaskSensitiveText(ev.InputSnippet)
	ev.OutputSnippet = MaskSensitiveText(ev.OutputSnippet)
	ev.HitRulesJson = MaskHitRulesJSON(ev.HitRulesJson)
}

// MaskModelAuditDataLookupItem strips raw content from a data lookup item
// returned to a reader without payload_read.
func MaskModelAuditDataLookupItem(item *model.ModelAuditDataLookupItem) {
	if item == nil {
		return
	}
	item.ExtractedText = MaskSensitiveText(item.ExtractedText)
	item.InputSnippet = MaskSensitiveText(item.InputSnippet)
	item.OutputSnippet = MaskSensitiveText(item.OutputSnippet)
	item.HitRulesJson = MaskHitRulesJSON(item.HitRulesJson)
}
