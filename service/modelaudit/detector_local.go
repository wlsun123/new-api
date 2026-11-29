package modelaudit

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
)

type textSpan struct {
	StartByte int
	EndByte   int
	Matched   string
}

type replySpan struct {
	StartUTF16 int
	EndUTF16   int
	Category   string
	RuleID     int
	RuleName   string
	Action     string
	Severity   string
	Matched    string
}

// acNode is one node in a rune-level Aho-Corasick trie.
type acNode struct {
	next    map[rune]*acNode
	fail    *acNode
	outputs []string
}

// acAutomaton performs O(N) case-insensitive multi-pattern keyword matching.
type acAutomaton struct {
	root *acNode
}

func buildACAutomaton(entries []string) *acAutomaton {
	root := &acNode{next: make(map[rune]*acNode)}
	added := 0
	for _, raw := range entries {
		term := strings.TrimSpace(raw)
		if term == "" {
			continue
		}
		lower := strings.ToLower(term)
		cur := root
		for _, r := range lower {
			child := cur.next[r]
			if child == nil {
				child = &acNode{next: make(map[rune]*acNode)}
				cur.next[r] = child
			}
			cur = child
		}
		cur.outputs = append(cur.outputs, term)
		added++
	}
	if added == 0 {
		return nil
	}

	// Build BFS failure links.
	queue := make([]*acNode, 0, len(root.next))
	for _, child := range root.next {
		child.fail = root
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for r, child := range cur.next {
			f := cur.fail
			for f != nil && f.next[r] == nil {
				f = f.fail
			}
			if f == nil {
				child.fail = root
			} else {
				child.fail = f.next[r]
			}
			if len(child.fail.outputs) > 0 {
				child.outputs = append(child.outputs, child.fail.outputs...)
			}
			queue = append(queue, child)
		}
	}
	return &acAutomaton{root: root}
}

func (a *acAutomaton) findAll(text string) []textSpan {
	if a == nil || a.root == nil || text == "" {
		return nil
	}
	var spans []textSpan
	cur := a.root
	for idx, r := range text {
		lr := unicode.ToLower(r)
		for cur != a.root && cur.next[lr] == nil {
			cur = cur.fail
		}
		if next := cur.next[lr]; next != nil {
			cur = next
		}
		if len(cur.outputs) == 0 {
			continue
		}
		endByte := idx + utf8.RuneLen(r)
		for _, matched := range cur.outputs {
			startByte := max(0, endByte-len(matched))
			spans = append(spans, textSpan{
				StartByte: startByte,
				EndByte:   endByte,
				Matched:   matched,
			})
		}
	}
	return spans
}

func (a *acAutomaton) matchFirst(text string) string {
	if a == nil || a.root == nil || text == "" {
		return ""
	}
	cur := a.root
	for _, r := range text {
		lr := unicode.ToLower(r)
		for cur != a.root && cur.next[lr] == nil {
			cur = cur.fail
		}
		if next := cur.next[lr]; next != nil {
			cur = next
		}
		if len(cur.outputs) > 0 {
			return cur.outputs[0]
		}
	}
	return ""
}

type compiledWordlist struct {
	wordlist     model.ModelAuditWordlist
	ac           *acAutomaton
	exactEntries []string
	regexes      []*regexp.Regexp
}

func buildCompiledWordlists(wordlists []model.ModelAuditWordlist) map[int]*compiledWordlist {
	out := make(map[int]*compiledWordlist, len(wordlists))
	for _, wl := range wordlists {
		cw := &compiledWordlist{wordlist: wl}
		var kwEntries []string
		for rawLine := range strings.SplitSeq(wl.EntriesText, "\n") {
			entry := strings.TrimSpace(rawLine)
			if entry == "" || strings.HasPrefix(entry, "#") {
				continue
			}
			switch wl.MatchMode {
			case "regex":
				if re, err := regexp.Compile(entry); err == nil {
					cw.regexes = append(cw.regexes, re)
				}
			case "exact":
				cw.exactEntries = append(cw.exactEntries, entry)
			default: // keyword / ac
				kwEntries = append(kwEntries, entry)
			}
		}
		if len(kwEntries) > 0 {
			cw.ac = buildACAutomaton(kwEntries)
		}
		out[wl.Id] = cw
	}
	return out
}

type piiPatternSpec struct {
	ruleName    string
	matched     string
	severity    string
	placeholder string
	re          *regexp.Regexp
}

var builtinPIIPatterns = []piiPatternSpec{
	{
		ruleName:    "builtin.pii.phone",
		matched:     "phone_number",
		severity:    "medium",
		placeholder: "[PHONE_REDACTED]",
		re:          regexp.MustCompile(`\b1[3-9]\d{9}\b`),
	},
	{
		ruleName:    "builtin.pii.id_card",
		matched:     "id_card",
		severity:    "high",
		placeholder: "[ID_CARD_REDACTED]",
		re:          regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`),
	},
	{
		ruleName:    "builtin.pii.api_key",
		matched:     "api_key",
		severity:    "high",
		placeholder: "[API_KEY_REDACTED]",
		re:          regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{12,}\b`),
	},
	{
		ruleName:    "builtin.pii.private_key",
		matched:     "private_key",
		severity:    "critical",
		placeholder: "[PRIVATE_KEY_REDACTED]",
		re:          regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
	},
	{
		ruleName:    "builtin.pii.email",
		matched:     "email",
		severity:    "low",
		placeholder: "[EMAIL_REDACTED]",
		re:          regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`),
	},
}

// RedactPII replaces detected PII spans with redaction placeholders and returns all hits.
func RedactPII(text string) (string, []DryRunHit) {
	if text == "" {
		return text, nil
	}
	var hits []DryRunHit
	sanitized := text
	for _, spec := range builtinPIIPatterns {
		if spec.re.MatchString(sanitized) {
			sanitized = spec.re.ReplaceAllString(sanitized, spec.placeholder)
			hits = append(hits, DryRunHit{
				RuleName: spec.ruleName,
				Stage:    "ingress",
				Category: "pii",
				Action:   "redact",
				Severity: spec.severity,
				Matched:  spec.matched,
			})
		}
	}
	return sanitized, hits
}

// FindPIISpans locates PII matches as UTF-16 code unit ranges for reply masking.
func FindPIISpans(text string) ([]replySpan, []DryRunHit) {
	if text == "" {
		return nil, nil
	}
	var spans []replySpan
	var hits []DryRunHit
	for _, spec := range builtinPIIPatterns {
		locs := spec.re.FindAllStringIndex(text, -1)
		if len(locs) == 0 {
			continue
		}
		hits = append(hits, DryRunHit{
			RuleName: spec.ruleName,
			Stage:    "reply",
			Category: "pii",
			Action:   "redact",
			Severity: spec.severity,
			Matched:  spec.matched,
		})
		for _, loc := range locs {
			startU16 := jsplugin.UTF16Len(text[:loc[0]])
			endU16 := startU16 + jsplugin.UTF16Len(text[loc[0]:loc[1]])
			spans = append(spans, replySpan{
				StartUTF16: startU16,
				EndUTF16:   endU16,
				Category:   "pii",
				RuleName:   spec.ruleName,
				Action:     "redact",
				Severity:   spec.severity,
				Matched:    spec.matched,
			})
		}
	}
	return spans, hits
}

func matchCompiledRule(rule model.ModelAuditRule, text string, compiled map[int]*compiledWordlist) string {
	cw, ok := compiled[rule.WordlistId]
	if !ok {
		return ""
	}
	switch cw.wordlist.MatchMode {
	case "regex":
		for _, re := range cw.regexes {
			if m := re.FindString(text); m != "" {
				return m
			}
		}
	case "exact":
		trimmed := strings.TrimSpace(text)
		for _, entry := range cw.exactEntries {
			if strings.EqualFold(trimmed, entry) {
				return entry
			}
		}
	default: // keyword / ac
		if cw.ac != nil {
			return cw.ac.matchFirst(text)
		}
	}
	return ""
}

func findCompiledRuleSpans(rule model.ModelAuditRule, text string, compiled map[int]*compiledWordlist) []replySpan {
	cw, ok := compiled[rule.WordlistId]
	if !ok {
		return nil
	}
	var spans []replySpan
	addByteSpan := func(startByte, endByte int, matched string) {
		if startByte < 0 || endByte <= startByte || endByte > len(text) {
			return
		}
		startU16 := jsplugin.UTF16Len(text[:startByte])
		endU16 := startU16 + jsplugin.UTF16Len(text[startByte:endByte])
		spans = append(spans, replySpan{
			StartUTF16: startU16,
			EndUTF16:   endU16,
			Category:   rule.Category,
			RuleID:     rule.Id,
			RuleName:   rule.Name,
			Action:     rule.Action,
			Severity:   rule.Severity,
			Matched:    matched,
		})
	}

	switch cw.wordlist.MatchMode {
	case "regex":
		for _, re := range cw.regexes {
			for _, loc := range re.FindAllStringIndex(text, -1) {
				addByteSpan(loc[0], loc[1], text[loc[0]:loc[1]])
			}
		}
	case "exact":
		trimmed := strings.TrimSpace(text)
		for _, entry := range cw.exactEntries {
			if strings.EqualFold(trimmed, entry) {
				addByteSpan(0, len(text), entry)
				break
			}
		}
	default:
		if cw.ac != nil {
			for _, m := range cw.ac.findAll(text) {
				addByteSpan(m.StartByte, m.EndByte, m.Matched)
			}
		}
	}
	return spans
}

// MaskTextSpans replaces matched spans in text with "***" for non-streaming redaction.
func MaskTextSpans(text string, spans []textSpan) string {
	if len(spans) == 0 || text == "" {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, sp := range spans {
		if sp.StartByte < cursor || sp.StartByte >= sp.EndByte || sp.EndByte > len(text) {
			continue
		}
		b.WriteString(text[cursor:sp.StartByte])
		b.WriteString("***")
		cursor = sp.EndByte
	}
	b.WriteString(text[cursor:])
	return b.String()
}
