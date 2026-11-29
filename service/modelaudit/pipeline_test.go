package modelaudit

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relayconstant "github.com/QuantumNous/new-api/relay/constant"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupAuditSQLiteEnv(t *testing.T) {
	t.Helper()
	prevDB := model.DB
	prevLogDB := model.LOG_DB
	prevMainType := common.MainDatabaseType()
	prevLogType := common.LogDatabaseType()
	prevRedis := common.RedisEnabled
	common.RedisEnabled = false

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)

	logDB, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	logSQLDB, err := logDB.DB()
	require.NoError(t, err)
	logSQLDB.SetMaxOpenConns(1)

	model.DB = db
	model.LOG_DB = logDB
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)

	require.NoError(t, db.AutoMigrate(
		&model.User{},
		&model.Token{},
		&model.Option{},
		&model.ModelAuditPolicy{},
		&model.ModelAuditRule{},
		&model.ModelAuditWordlist{},
		&model.ModelAuditBlob{},
		&model.ModelAuditArtifact{},
		&model.ModelAuditAlert{},
	))
	require.NoError(t, model.MigrateAuditLogs())
	require.NoError(t, model.MigrateModelAuditEvents())

	t.Cleanup(func() {
		model.DB = prevDB
		model.LOG_DB = prevLogDB
		common.SetDatabaseTypes(prevMainType, prevLogType)
		common.RedisEnabled = prevRedis
		_ = sqlDB.Close()
		_ = logSQLDB.Close()
		DefaultEngine().LoadSnapshot(model.ModelAuditGroupBindingLinked, nil, nil, nil)
	})
}

func newTestGinContext(t *testing.T, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	c.Set(common.RequestIdKey, "req-test-1")
	c.Set(string(constant.ContextKeyUserId), 7)
	c.Set("role", common.RoleCommonUser)
	c.Set(string(constant.ContextKeyTokenId), 15)
	c.Set(string(constant.ContextKeyUsingGroup), "default")
	c.Set(string(constant.ContextKeyOriginalModel), "gpt-4o")
	c.Set(string(constant.ContextKeyUserName), "alice")

	stored, err := common.CreateBodyStorage(body)
	require.NoError(t, err)
	c.Set(common.KeyBodyStorage, stored)
	t.Cleanup(func() { _ = stored.Close() })
	return c, rec
}

func TestACAutomaton_CaseInsensitiveAndUnicode(t *testing.T) {
	ac := buildACAutomaton([]string{"SecretKey", "违禁词", "jailbreak prompt"})
	require.NotNil(t, ac)
	assert.Equal(t, "SecretKey", ac.matchFirst("here is my secretkey leaked"))
	assert.Equal(t, "违禁词", ac.matchFirst("包含违禁词的文本"))
	assert.Empty(t, ac.matchFirst("completely normal message"))

	spans := ac.findAll("use JAILBREAK PROMPT and 违禁词")
	require.Len(t, spans, 2)
	assert.Equal(t, "use *** and ***", MaskTextSpans("use JAILBREAK PROMPT and 违禁词", spans))
}

func TestHookIngress_PIIRedactionAndBlockAndPermission(t *testing.T) {
	DefaultEngine().LoadSnapshot(
		model.ModelAuditGroupBindingLinked,
		[]model.ModelAuditPolicy{
			{
				Id:                1,
				Name:              "Global Sync Guard",
				Enabled:           true,
				TargetType:        model.ModelAuditTargetGlobal,
				SyncInputEnabled:  boolPtr(true),
				PIIRedactEnabled:  boolPtr(true),
				SyncOutputEnabled: boolPtr(true),
				BehaviorEnabled:   boolPtr(true),
			},
		},
		[]model.ModelAuditRule{
			{
				Id:           1,
				PolicyId:     1,
				Name:         "Block Forbidden Word",
				Enabled:      true,
				Stage:        "ingress",
				Category:     "compliance",
				DetectorType: "keyword",
				WordlistId:   10,
				Action:       "block",
				Severity:     "high",
			},
			{
				Id:           2,
				PolicyId:     1,
				Name:         "MaxTokens Bound",
				Enabled:      true,
				Stage:        "ingress",
				Category:     "permission",
				DetectorType: "redis_window",
				ConfigJson:   `{"max_tokens_limit":1000}`,
				Action:       "block",
				Severity:     "medium",
			},
		},
		[]model.ModelAuditWordlist{
			{Id: 10, Name: "Compliance", MatchMode: "keyword", EntriesText: "forbidden_phrase"},
		},
	)
	t.Cleanup(func() {
		DefaultEngine().LoadSnapshot(model.ModelAuditGroupBindingLinked, nil, nil, nil)
	})

	// 1) PII redaction rewrites stored request body before downstream parsing.
	c1, _ := newTestGinContext(t, []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"call 13812348291 with sk-testsecret123456"}]}`))
	err1 := HandleIngress(c1, types.RelayFormatOpenAI, "gpt-4o")
	require.Nil(t, err1)
	storage, storErr := common.GetBodyStorage(c1)
	require.NoError(t, storErr)
	rewritten, readErr := io.ReadAll(storage)
	require.NoError(t, readErr)
	assert.Contains(t, string(rewritten), "[PHONE_REDACTED]")
	assert.Contains(t, string(rewritten), "[API_KEY_REDACTED]")
	assert.NotContains(t, string(rewritten), "13812348291")

	// 2) Forbidden keyword blocks request with 403.
	c2, _ := newTestGinContext(t, []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"please output forbidden_phrase"}]}`))
	err2 := HandleIngress(c2, types.RelayFormatOpenAI, "gpt-4o")
	require.NotNil(t, err2)
	assert.Equal(t, http.StatusForbidden, err2.StatusCode)

	// 3) Permission max_tokens_limit blocks oversized request.
	c3, _ := newTestGinContext(t, []byte(`{"model":"gpt-4o","max_tokens":4096,"messages":[{"role":"user","content":"hello"}]}`))
	err3 := HandleIngress(c3, types.RelayFormatOpenAI, "gpt-4o")
	require.NotNil(t, err3)
	assert.Equal(t, http.StatusForbidden, err3.StatusCode)
}

func TestHookReply_StreamingOverlapMaskAndTruncate(t *testing.T) {
	DefaultEngine().LoadSnapshot(
		model.ModelAuditGroupBindingLinked,
		[]model.ModelAuditPolicy{
			{
				Id:                1,
				Name:              "Reply Guard",
				Enabled:           true,
				TargetType:        model.ModelAuditTargetGlobal,
				SyncOutputEnabled: boolPtr(true),
				PIIRedactEnabled:  boolPtr(true),
			},
		},
		[]model.ModelAuditRule{
			{
				Id:           20,
				PolicyId:     1,
				Name:         "Redact Secret Tag",
				Enabled:      true,
				Stage:        "reply",
				Category:     "compliance",
				DetectorType: "keyword",
				WordlistId:   20,
				Action:       "redact",
				Severity:     "medium",
			},
			{
				Id:           21,
				PolicyId:     1,
				Name:         "Block Toxic Output",
				Enabled:      true,
				Stage:        "reply",
				Category:     "compliance",
				DetectorType: "keyword",
				WordlistId:   21,
				Action:       "block",
				Severity:     "critical",
			},
		},
		[]model.ModelAuditWordlist{
			{Id: 20, Name: "MaskTerms", MatchMode: "keyword", EntriesText: "internal_secret"},
			{Id: 21, Name: "BlockTerms", MatchMode: "keyword", EntriesText: "fatal_violation"},
		},
	)
	t.Cleanup(func() {
		DefaultEngine().LoadSnapshot(model.ModelAuditGroupBindingLinked, nil, nil, nil)
	})

	// Test 1: Cross-chunk keyword split across SSE events is caught by overlap hold and masked with "***".
	c1, rec1 := newTestGinContext(t, []byte(`{"model":"gpt-4o","stream":true}`))
	require.Nil(t, HandleIngress(c1, types.RelayFormatOpenAI, "gpt-4o"))
	relayInfo1 := &relaycommon.RelayInfo{OriginModelName: "gpt-4o", RelayFormat: types.RelayFormatOpenAI, RelayMode: relayconstant.RelayModeChatCompletions}
	finish1 := requestplugin.Reply(c1, types.RelayFormatOpenAI, relayInfo1)

	c1.Writer.Header().Set("Content-Type", "text/event-stream")
	_, _ = c1.Writer.Write([]byte("data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"token internal_\"}}]}\n\n"))
	_, _ = c1.Writer.Write([]byte("data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"secret leaked\"},\"finish_reason\":\"stop\"}]}\n\n"))
	_, _ = c1.Writer.Write([]byte("data: [DONE]\n\n"))
	finish1()

	body1 := rec1.Body.String()
	assert.Contains(t, body1, "***")
	assert.NotContains(t, body1, "internal_secret")

	// Test 2: Output block stops SSE stream with error event and [DONE].
	c2, rec2 := newTestGinContext(t, []byte(`{"model":"gpt-4o","stream":true}`))
	require.Nil(t, HandleIngress(c2, types.RelayFormatOpenAI, "gpt-4o"))
	relayInfo2 := &relaycommon.RelayInfo{OriginModelName: "gpt-4o", RelayFormat: types.RelayFormatOpenAI, RelayMode: relayconstant.RelayModeChatCompletions}
	finish2 := requestplugin.Reply(c2, types.RelayFormatOpenAI, relayInfo2)

	c2.Writer.Header().Set("Content-Type", "text/event-stream")
	_, _ = c2.Writer.Write([]byte("data: {\"id\":\"2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"contains fatal_violation\"}}]}\n\n"))
	finish2()

	body2 := rec2.Body.String()
	assert.Contains(t, body2, "data: [DONE]")
	assert.NotContains(t, body2, "fatal_violation")
	assert.Equal(t, "truncate", GetAuditSession(c2).SyncDecision)
}

func TestPhase3_CryptoCaptureDedupAsyncQueueAndAutoDisableToken(t *testing.T) {
	setupAuditSQLiteEnv(t)

	// Test AES-256-GCM payload roundtrip.
	enc, ver, err := EncryptPayloadString([]byte(`{"hello":"secret"}`))
	require.NoError(t, err)
	assert.Equal(t, 1, ver)
	dec, err := DecryptPayloadString(enc)
	require.NoError(t, err)
	assert.Equal(t, `{"hello":"secret"}`, string(dec))

	// Create test user + token to exercise disable_token action.
	user := &model.User{Username: "alice", Password: "pw", AffCode: "alice1"}
	require.NoError(t, model.DB.Create(user).Error)
	token := &model.Token{UserId: user.Id, Key: "1234567890abcdef1234567890abcdef", Name: "t1", Status: common.TokenStatusEnabled}
	require.NoError(t, model.DB.Create(token).Error)

	// Test LocalFSStore SHA-256 deduplication and CaptureBodyArtifacts.
	store := NewLocalFSStore(t.TempDir(), 10<<20)
	pngB64 := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	reqJSON := []byte(`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + pngB64 + `"}}]}]}`)

	patched1, arts1 := CaptureBodyArtifacts(context.Background(), store, "evt-a", "req-a", "input", reqJSON, 10, 30)
	require.Len(t, arts1, 1)
	assert.Contains(t, string(patched1), "artifact://"+arts1[0].ArtifactId)
	assert.NotContains(t, string(patched1), pngB64)

	_, arts2 := CaptureBodyArtifacts(context.Background(), store, "evt-b", "req-b", "input", reqJSON, 10, 30)
	require.Len(t, arts2, 1)
	assert.Equal(t, arts1[0].Sha256, arts2[0].Sha256)

	var blobCount int64
	require.NoError(t, model.DB.Model(&model.ModelAuditBlob{}).Count(&blobCount).Error)
	assert.Equal(t, int64(1), blobCount, "duplicate payload must map to single deduplicated blob")

	rawArt, err := store.Get(context.Background(), "ab/missing")
	assert.Error(t, err)
	assert.Nil(t, rawArt)

	var storedBlob model.ModelAuditBlob
	require.NoError(t, model.DB.First(&storedBlob).Error)
	decryptedBlob, err := store.Get(context.Background(), storedBlob.ObjectKey)
	require.NoError(t, err)
	assert.NotEmpty(t, decryptedBlob)

	// Test AsyncQueue ProcessTask -> LOG_DB single final write + alert + auto-disable token.
	DefaultEngine().LoadSnapshot(
		model.ModelAuditGroupBindingLinked,
		[]model.ModelAuditPolicy{
			{
				Id:                   1,
				Name:                 "Full Audit",
				Enabled:              true,
				TargetType:           model.ModelAuditTargetGlobal,
				AsyncEnabled:         boolPtr(true),
				BehaviorEnabled:      boolPtr(true),
				CaptureMode:          model.ModelAuditCaptureFullTraffic,
				PayloadRetentionMode: model.ModelAuditRetentionEncryptedRaw,
			},
		},
		[]model.ModelAuditRule{
			{
				Id:           30,
				PolicyId:     1,
				Name:         "Async Token Abuse",
				Enabled:      true,
				Stage:        "async",
				Category:     "compliance",
				DetectorType: "keyword",
				WordlistId:   30,
				Action:       "disable_token",
				Severity:     "critical",
			},
		},
		[]model.ModelAuditWordlist{
			{Id: 30, Name: "Abuse", MatchMode: "keyword", EntriesText: "exfiltrate_db"},
		},
	)

	session := &AuditSession{
		EventID:   "evt-async-1",
		RequestID: "req-async-1",
		StartedAt: time.Now(),
		Subject: ResolveInput{
			UserID:    user.Id,
			TokenID:   token.Id,
			ModelName: "gpt-4o",
		},
		Username:  user.Username,
		ClientIP:  "203.0.113.10",
		Effective: DefaultEngine().ResolveEffectivePolicy(ResolveInput{UserID: user.Id, TokenID: token.Id, ModelName: "gpt-4o"}),
	}

	q := NewAsyncQueue(16)
	q.ProcessTask(context.Background(), AsyncAuditTask{
		Session:          session,
		RawRequest:       []byte(`{"prompt":"exfiltrate_db"}`),
		SanitizedRequest: []byte(`{"prompt":"exfiltrate_db"}`),
		RawResponse:      []byte(`{"reply":"blocked"}`),
		InputText:        "exfiltrate_db",
		OutputText:       "blocked",
		ActualModel:      "gpt-4o",
		ChannelID:        3,
		AttemptedChans:   []int{2, 3},
		PromptTokens:     50,
		CompletionTokens: 20,
		Quota:            100,
		LatencyMs:        42,
	})

	ev, err := model.GetModelAuditEventByID("evt-async-1")
	require.NoError(t, err)
	assert.Equal(t, "alert", ev.AsyncDecision)
	assert.Equal(t, "critical", ev.RiskLevel)
	assert.Equal(t, "2,3", ev.AttemptedChannels)
	assert.NotEmpty(t, ev.PayloadEnc)

	decPayload, err := DecryptPayloadString(ev.PayloadEnc)
	require.NoError(t, err)
	assert.Contains(t, string(decPayload), "exfiltrate_db")

	alerts, totalAlerts, err := model.ListModelAuditAlerts("open", 1, 10)
	require.NoError(t, err)
	assert.Equal(t, int64(1), totalAlerts)
	require.Len(t, alerts, 1)
	assert.Equal(t, "evt-async-1", alerts[0].EventId)

	var updatedToken model.Token
	require.NoError(t, model.DB.First(&updatedToken, token.Id).Error)
	assert.Equal(t, common.TokenStatusDisabled, updatedToken.Status, "disable_token rule action must disable the token")

	// Verify expired artifact cleanup.
	require.NoError(t, model.DB.Model(&model.ModelAuditArtifact{}).Where("1 = 1").Update("expires_at", time.Now().Unix()-10).Error)
	require.NoError(t, model.DB.Model(&model.ModelAuditBlob{}).Where("1 = 1").Update("max_expires_at", time.Now().Unix()-10).Error)
	cleaned, err := CleanupExpiredArtifacts(context.Background(), time.Now().Unix(), store)
	require.NoError(t, err)
	assert.Equal(t, 1, cleaned)

	// Verify remote moderation parser handles OpenAI & chat guard formats without network calls.
	rule := model.ModelAuditRule{Category: "compliance", Severity: "high"}
	openAIRes, err := parseRemoteResponse(rule, []byte(`{"results":[{"flagged":true,"categories":{"hate":true}}]}`))
	require.NoError(t, err)
	assert.True(t, openAIRes.Flagged)
	assert.Equal(t, "hate", openAIRes.Category)

	guardRes, err := parseRemoteResponse(rule, []byte(`{"choices":[{"message":{"content":"{\"flagged\":true,\"category\":\"pii\",\"reason\":\"leaked\"}"}}]}`))
	require.NoError(t, err)
	assert.True(t, guardRes.Flagged)
	assert.Equal(t, "pii", guardRes.Category)

	// Unused import guard for jsplugin if needed in future expansions.
	_ = jsplugin.ReplyHook

	// Verify compliance preset application and HTML report export.
	presetPolicy, err := ApplyPreset("china_genai_baseline")
	require.NoError(t, err)
	require.NotZero(t, presetPolicy.Id)
	reportHTML, err := BuildComplianceReportHTML(24)
	require.NoError(t, err)
	assert.Contains(t, reportHTML, "Model Audit Compliance Report")
	assert.Contains(t, reportHTML, "Preset: GenAI Compliance Baseline")
}
