package modelaudit

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const (
	auditSessionContextKey  = "model_audit_session"
	maxCaptureResponseBytes = 256 << 10 // 256 KiB per response snapshot
	auditSubjectCacheTTL    = 5         // seconds; bounds the cost of independent group resolution
)

type auditSubjectCacheEntry struct {
	department string
	role       int
	expiresAt  int64
}

var (
	auditSubjectCache   sync.Map
	auditSubjectSweepAt atomic.Int64
)

// AuditSession holds per-request audit state across ingress, reply, and report stages.
type AuditSession struct {
	mu                   sync.Mutex
	EventID              string
	RequestID            string
	Format               types.RelayFormat
	StartedAt            time.Time
	Subject              ResolveInput
	Username             string
	ClientIP             string
	Effective            EffectivePolicy
	RawRequestBody       []byte
	SanitizedRequestBody []byte
	MultipartContentType string
	InputText            string
	OutputText           string
	SyncDecision         string
	AsyncDecision        string
	Hits                 []DryRunHit
	CaptureWriter        *responseCaptureWriter
	Reported             bool
	BlockedAtIngress     bool
}

func (s *AuditSession) AddHits(hits ...DryRunHit) {
	if s == nil || len(hits) == 0 {
		return
	}
	s.mu.Lock()
	s.Hits = append(s.Hits, hits...)
	s.mu.Unlock()
}

func (s *AuditSession) SetSyncDecision(decision string) {
	if s == nil || decision == "" {
		return
	}
	s.mu.Lock()
	// Priority: block > truncate > redact > bypass > allow
	if decisionRank(decision) > decisionRank(s.SyncDecision) {
		s.SyncDecision = decision
	}
	s.mu.Unlock()
}

func decisionRank(d string) int {
	switch d {
	case "block":
		return 5
	case "truncate":
		return 4
	case "redact":
		return 3
	case "bypass":
		return 2
	case "allow":
		return 1
	default:
		return 0
	}
}

func GetAuditSession(c *gin.Context) *AuditSession {
	if c == nil {
		return nil
	}
	val, ok := c.Get(auditSessionContextKey)
	if !ok {
		return nil
	}
	session, _ := val.(*AuditSession)
	return session
}

func SetAuditSession(c *gin.Context, session *AuditSession) {
	if c != nil && session != nil {
		c.Set(auditSessionContextKey, session)
	}
}

// ResolveInputFromContext builds the policy evaluation subject from Gin context.
func ResolveInputFromContext(c *gin.Context, modelName string) ResolveInput {
	in := ResolveInput{
		Now: time.Now().Unix(),
	}
	if c == nil {
		return in
	}
	in.UserID = c.GetInt(string(constant.ContextKeyUserId))
	in.UserRole = c.GetInt("role")
	in.TokenID = c.GetInt(string(constant.ContextKeyTokenId))
	in.ChannelID = c.GetInt(string(constant.ContextKeyChannelId))
	in.BillingGroup = c.GetString(string(constant.ContextKeyUsingGroup))
	if in.BillingGroup == "" {
		in.BillingGroup = c.GetString(string(constant.ContextKeyTokenGroup))
	}
	if in.BillingGroup == "" {
		in.BillingGroup = c.GetString(string(constant.ContextKeyUserGroup))
	}
	in.ModelName = strings.TrimSpace(modelName)
	if in.ModelName == "" {
		in.ModelName = common.GetContextKeyString(c, constant.ContextKeyOriginalModel)
	}

	// Only look up AuditDepartment when independent group binding is active.
	if in.UserID > 0 && DefaultEngine().GroupBindingMode() == model.ModelAuditGroupBindingIndependent {
		now := time.Now().Unix()
		if cached, ok := auditSubjectCache.Load(in.UserID); ok {
			if entry, ok := cached.(auditSubjectCacheEntry); ok && entry.expiresAt > now {
				in.AuditDepartment = entry.department
				if in.UserRole == 0 {
					in.UserRole = entry.role
				}
				return in
			}
		}
		if u, err := model.GetUserById(in.UserID, false); err == nil && u != nil {
			in.AuditDepartment = u.AuditDepartment
			if in.UserRole == 0 {
				in.UserRole = u.Role
			}
			auditSubjectCache.Store(in.UserID, auditSubjectCacheEntry{
				department: u.AuditDepartment,
				role:       u.Role,
				expiresAt:  now + auditSubjectCacheTTL,
			})
			sweepAuditSubjectCache(now)
		}
	}
	return in
}

// sweepAuditSubjectCache drops expired entries at most once per TTL window so
// a long-lived process does not retain every user it has ever seen.
func sweepAuditSubjectCache(now int64) {
	last := auditSubjectSweepAt.Load()
	if last > 0 && now-last < auditSubjectCacheTTL {
		return
	}
	if !auditSubjectSweepAt.CompareAndSwap(last, now) {
		return
	}
	auditSubjectCache.Range(func(key, value any) bool {
		if entry, ok := value.(auditSubjectCacheEntry); ok && entry.expiresAt <= now {
			auditSubjectCache.Delete(key)
		}
		return true
	})
}

type textFieldRef struct {
	Path string
	Text string
}

// ExtractPromptTextFields locates user/system prompt text fields in a JSON request body.
func ExtractPromptTextFields(format types.RelayFormat, body []byte) []textFieldRef {
	if len(body) == 0 || !gjson.ValidBytes(body) {
		return nil
	}
	root := gjson.ParseBytes(body)
	var refs []textFieldRef
	addIfString := func(path string, val gjson.Result) {
		if val.Type == gjson.String && val.Str != "" {
			refs = append(refs, textFieldRef{Path: path, Text: val.Str})
		}
	}

	switch format {
	case types.RelayFormatClaude:
		if sys := root.Get("system"); sys.Type == gjson.String {
			addIfString("system", sys)
		} else if sys.IsArray() {
			for i, part := range sys.Array() {
				addIfString("system."+strconv.Itoa(i)+".text", part.Get("text"))
			}
		}
		for i, msg := range root.Get("messages").Array() {
			prefix := "messages." + strconv.Itoa(i) + ".content"
			content := msg.Get("content")
			if content.Type == gjson.String {
				addIfString(prefix, content)
			} else if content.IsArray() {
				for j, part := range content.Array() {
					addIfString(prefix+"."+strconv.Itoa(j)+".text", part.Get("text"))
				}
			}
		}
	case types.RelayFormatGemini:
		if sys := root.Get("systemInstruction"); sys.IsObject() {
			for j, part := range sys.Get("parts").Array() {
				addIfString("systemInstruction.parts."+strconv.Itoa(j)+".text", part.Get("text"))
			}
		}
		for i, content := range root.Get("contents").Array() {
			for j, part := range content.Get("parts").Array() {
				addIfString("contents."+strconv.Itoa(i)+".parts."+strconv.Itoa(j)+".text", part.Get("text"))
			}
		}
	case types.RelayFormatOpenAIResponses:
		addIfString("instructions", root.Get("instructions"))
		inp := root.Get("input")
		if inp.Type == gjson.String {
			addIfString("input", inp)
		} else if inp.IsArray() {
			for i, item := range inp.Array() {
				prefix := "input." + strconv.Itoa(i)
				content := item.Get("content")
				if content.Type == gjson.String {
					addIfString(prefix+".content", content)
				} else if content.IsArray() {
					for j, part := range content.Array() {
						addIfString(prefix+".content."+strconv.Itoa(j)+".text", part.Get("text"))
					}
				}
			}
		}
	default:
		// OpenAI Chat / Embeddings / Images / Task / Midjourney
		for i, msg := range root.Get("messages").Array() {
			prefix := "messages." + strconv.Itoa(i) + ".content"
			content := msg.Get("content")
			if content.Type == gjson.String {
				addIfString(prefix, content)
			} else if content.IsArray() {
				for j, part := range content.Array() {
					addIfString(prefix+"."+strconv.Itoa(j)+".text", part.Get("text"))
				}
			}
		}
		addIfString("prompt", root.Get("prompt"))
		if inp := root.Get("input"); inp.Type == gjson.String {
			addIfString("input", inp)
		}
	}
	return refs
}

// responseCaptureWriter records bounded response bytes sent to the client.
type responseCaptureWriter struct {
	gin.ResponseWriter
	mu      sync.Mutex
	kept    []byte
	written int64
}

func (w *responseCaptureWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.recordBytes(data[:n])
	return n, err
}

func (w *responseCaptureWriter) WriteString(text string) (int, error) {
	n, err := w.ResponseWriter.WriteString(text)
	if n > 0 {
		w.recordBytes([]byte(text[:n]))
	}
	return n, err
}

func (w *responseCaptureWriter) recordBytes(data []byte) {
	w.mu.Lock()
	w.written += int64(len(data))
	if len(w.kept) < maxCaptureResponseBytes {
		rem := maxCaptureResponseBytes - len(w.kept)
		w.kept = append(w.kept, data[:min(len(data), rem)]...)
	}
	w.mu.Unlock()
}

func (w *responseCaptureWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]byte, len(w.kept))
	copy(out, w.kept)
	return out
}

func (w *responseCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
