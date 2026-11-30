package model

import (
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupModelAuditSQLiteDB(t *testing.T) {
	t.Helper()
	prevDB := DB
	prevLogDB := LOG_DB
	prevMainType := common.MainDatabaseType()
	prevLogType := common.LogDatabaseType()
	common.OptionMapRWMutex.Lock()
	prevOptionMap := common.OptionMap
	common.OptionMap = make(map[string]string)
	common.OptionMapRWMutex.Unlock()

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

	DB = db
	LOG_DB = logDB
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)

	t.Cleanup(func() {
		DB = prevDB
		LOG_DB = prevLogDB
		common.SetDatabaseTypes(prevMainType, prevLogType)
		common.OptionMapRWMutex.Lock()
		common.OptionMap = prevOptionMap
		common.OptionMapRWMutex.Unlock()
		_ = sqlDB.Close()
		_ = logSQLDB.Close()
	})
}

func TestModelAuditSQLiteMigrationAndCRUD(t *testing.T) {
	setupModelAuditSQLiteDB(t)

	// Run migrations twice to prove idempotency.
	for range 2 {
		require.NoError(t, DB.AutoMigrate(
			&User{},
			&Option{},
			&SystemTask{},
			&ModelAuditPolicy{},
			&ModelAuditRule{},
			&ModelAuditWordlist{},
			&ModelAuditBlob{},
			&ModelAuditArtifact{},
			&ModelAuditAlert{},
		))
		require.NoError(t, MigrateModelAuditEvents())
	}

	// Verify User.AuditDepartment persists.
	user := &User{
		Username:        "audit_tester",
		Password:        "hashed",
		AuditDepartment: "cs-dept",
		AffCode:         "aud123",
	}
	require.NoError(t, DB.Create(user).Error)
	var loadedUser User
	require.NoError(t, DB.First(&loadedUser, user.Id).Error)
	assert.Equal(t, "cs-dept", loadedUser.AuditDepartment)

	// Group binding mode toggle + sync task bump.
	assert.Equal(t, ModelAuditGroupBindingLinked, GetModelAuditGroupBindingMode())
	require.NoError(t, SetModelAuditGroupBindingMode(ModelAuditGroupBindingIndependent))
	assert.Equal(t, ModelAuditGroupBindingIndependent, GetModelAuditGroupBindingMode())

	// Policy validation and CRUD.
	invalidScope := &ModelAuditPolicy{
		Name:       "Bad Scope",
		TargetType: ModelAuditTargetGlobal,
		ScopeJson:  "{not-json",
	}
	require.Error(t, CreateModelAuditPolicy(invalidScope))

	invalidRetention := &ModelAuditPolicy{
		Name:                 "Bad Retention",
		TargetType:           ModelAuditTargetGlobal,
		PayloadRetentionMode: "plaintext_forever",
	}
	require.Error(t, CreateModelAuditPolicy(invalidRetention))

	syncTrue := true
	policy := &ModelAuditPolicy{
		Name:                 "Global Guard",
		Enabled:              true,
		Priority:             10,
		TargetType:           ModelAuditTargetGlobal,
		ScopeJson:            `{"models":["gpt-4*"]}`,
		SyncInputEnabled:     &syncTrue,
		PayloadRetentionMode: ModelAuditRetentionSanitized,
		CaptureMode:          ModelAuditCaptureRuleMatched,
		SampleRate:           1,
	}
	require.NoError(t, CreateModelAuditPolicy(policy))
	require.NotZero(t, policy.Id)

	// Wordlist and rule CRUD.
	wl := &ModelAuditWordlist{
		Name:        "ForbiddenTerms",
		Category:    "compliance",
		MatchMode:   "keyword",
		EntriesText: "secret_token",
	}
	require.NoError(t, CreateModelAuditWordlist(wl))
	assert.Equal(t, 1, wl.Version)
	wl.EntriesText = "secret_token\nbanned_phrase"
	require.NoError(t, UpdateModelAuditWordlist(wl))
	assert.Equal(t, 2, wl.Version)

	rule := &ModelAuditRule{
		PolicyId:     policy.Id,
		Name:         "Block Forbidden",
		Enabled:      true,
		Stage:        "ingress",
		Category:     "compliance",
		DetectorType: "keyword",
		WordlistId:   wl.Id,
		Action:       "block",
		Severity:     "high",
	}
	require.NoError(t, CreateModelAuditRule(rule))

	rules, err := ListModelAuditRules(policy.Id)
	require.NoError(t, err)
	require.Len(t, rules, 1)

	// Delete policy cascades to its rules.
	require.NoError(t, DeleteModelAuditPolicy(policy.Id))
	rulesAfterDelete, err := ListModelAuditRules(policy.Id)
	require.NoError(t, err)
	assert.Empty(t, rulesAfterDelete)

	// LOG_DB event + Blob + Artifact + Alert persistence.
	ev := &ModelAuditEvent{
		EventId:      "evt-1",
		RequestId:    "req-1",
		CreatedAt:    1700000000,
		UserId:       user.Id,
		Username:     user.Username,
		ModelName:    "gpt-4o",
		SyncDecision: "block",
		RiskLevel:    "high",
	}
	require.NoError(t, LOG_DB.Create(ev).Error)

	blob := &ModelAuditBlob{
		Sha256:         "abc123",
		MimeType:       "image/png",
		SizeBytes:      1024,
		StorageBackend: "local",
		ObjectKey:      "ab/c1/abc123.enc",
		Encrypted:      true,
		KeyVersion:     1,
	}
	require.NoError(t, DB.Create(blob).Error)

	artifact := &ModelAuditArtifact{
		ArtifactId: "art-1",
		EventId:    ev.EventId,
		RequestId:  ev.RequestId,
		Direction:  "input",
		MediaType:  "image",
		MimeType:   "image/png",
		Sha256:     blob.Sha256,
	}
	require.NoError(t, DB.Create(artifact).Error)

	alert := &ModelAuditAlert{
		EventId:      ev.EventId,
		AlertType:    "compliance_high",
		Severity:     "high",
		Status:       "open",
		TargetUserId: user.Id,
		Summary:      "Blocked forbidden phrase",
	}
	require.NoError(t, DB.Create(alert).Error)

	var syncTaskCount int64
	require.NoError(t, DB.Model(&SystemTask{}).Where("type = ?", SyncTaskType(SyncTopicModelAudit)).Count(&syncTaskCount).Error)
	assert.GreaterOrEqual(t, syncTaskCount, int64(5))
}

func TestModelAuditInitLogDBSingleDatabaseSQLite(t *testing.T) {
	setupModelAuditSQLiteDB(t)
	t.Setenv("LOG_SQL_DSN", "")

	prevMaster := common.IsMasterNode
	common.IsMasterNode = true
	t.Cleanup(func() {
		common.IsMasterNode = prevMaster
	})

	// Calling InitLogDB without LOG_SQL_DSN must migrate both audit_logs and
	// model_audit_events into the primary DB (and remain idempotent across runs).
	require.NoError(t, DB.AutoMigrate(&ModelAuditAlert{}))
	for range 2 {
		require.NoError(t, InitLogDB())
	}

	assert.Equal(t, DB, LOG_DB)
	assert.True(t, LOG_DB.Migrator().HasTable(&AuditLog{}))
	assert.True(t, LOG_DB.Migrator().HasTable(&ModelAuditEvent{}))

	overview, err := GetModelAuditOverview(0)
	require.NoError(t, err)
	assert.Zero(t, overview.TotalEvents)
}

func TestModelAuditDataLookupFilteringAndLineageHydration(t *testing.T) {
	setupModelAuditSQLiteDB(t)
	require.NoError(t, DB.AutoMigrate(
		&User{},
		&Token{},
		&Channel{},
		&Option{},
		&SystemTask{},
		&ModelAuditPolicy{},
		&ModelAuditBlob{},
		&ModelAuditArtifact{},
	))
	require.NoError(t, MigrateModelAuditEvents())

	user := &User{
		Username:        "bob_lookup",
		Password:        "hashed",
		Group:           "vip",
		AuditDepartment: "security-dept",
		AffCode:         "lkp123",
	}
	require.NoError(t, DB.Create(user).Error)

	tok := &Token{
		UserId: user.Id,
		Name:   "tk-lookup",
		Key:    "lookupkey000100010001000100010001",
		Status: common.TokenStatusEnabled,
	}
	require.NoError(t, DB.Create(tok).Error)

	ch := &Channel{
		Name:   "OpenAI Primary",
		Type:   1,
		Status: common.ChannelStatusEnabled,
	}
	require.NoError(t, DB.Create(ch).Error)

	pol := &ModelAuditPolicy{
		Name:       "Security Guard",
		TargetType: ModelAuditTargetGlobal,
		Enabled:    true,
		SampleRate: 1,
	}
	require.NoError(t, CreateModelAuditPolicy(pol))

	require.NoError(t, LOG_DB.Create(&ModelAuditEvent{
		EventId:           "evt-lkp-blocked",
		RequestId:         "req-lkp-1",
		CreatedAt:         2000,
		UserId:            user.Id,
		Username:          user.Username,
		TokenId:           tok.Id,
		GroupName:         "vip",
		AuditDepartment:   "security-dept",
		ModelName:         "gpt-4o",
		ActualModel:       "",
		ChannelId:         0,
		AttemptedChannels: "1",
		ClientIp:          "10.0.0.9",
		PolicyId:          pol.Id,
		SyncDecision:      "block",
		RiskLevel:         "critical",
		HitCategories:     "compliance",
		InputSnippet:      "blocked pdf upload",
	}).Error)

	require.NoError(t, LOG_DB.Create(&ModelAuditEvent{
		EventId:           "evt-lkp-allowed",
		RequestId:         "req-lkp-2",
		CreatedAt:         3000,
		UserId:            user.Id,
		Username:          user.Username,
		TokenId:           tok.Id,
		GroupName:         "vip",
		AuditDepartment:   "security-dept",
		ModelName:         "claude-3-5-sonnet",
		ActualModel:       "claude-3-5-sonnet-20241022",
		ChannelId:         ch.Id,
		AttemptedChannels: "1,2",
		ClientIp:          "10.0.0.10",
		PolicyId:          pol.Id,
		SyncDecision:      "allow",
		RiskLevel:         "low",
		InputSnippet:      "clean audio summary",
	}).Error)

	require.NoError(t, DB.Create(&ModelAuditBlob{
		Sha256:         "sha_pdf_01",
		MimeType:       "application/pdf",
		SizeBytes:      2048,
		StorageBackend: "local",
		ObjectKey:      "sh/a_/sha_pdf_01.enc",
		Encrypted:      true,
		KeyVersion:     1,
	}).Error)
	require.NoError(t, DB.Create(&ModelAuditArtifact{
		ArtifactId:    "art-pdf-1",
		EventId:       "evt-lkp-blocked",
		RequestId:     "req-lkp-1",
		Direction:     "input",
		MediaType:     "file",
		MimeType:      "application/pdf",
		Filename:      "secret-contract.pdf",
		SizeBytes:     2048,
		Sha256:        "sha_pdf_01",
		ExtractedText: "Confidential M&A Contract",
		IsSensitive:   true,
		CreatedAt:     2000,
	}).Error)

	// Filter by file + department + sync_decision=block.
	items, total, err := SearchModelAuditDataLookup(ModelAuditDataLookupFilter{
		DataType:        "file",
		AuditDepartment: "security-dept",
		SyncDecision:    "block",
		Keyword:         "contract",
	}, 1, 20)
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	require.Len(t, items, 1)
	assert.Equal(t, "art-pdf-1", items[0].ArtifactId)
	assert.Equal(t, "tk-lookup", items[0].TokenName)
	assert.Equal(t, "Security Guard", items[0].PolicyName)
	assert.False(t, items[0].SubmittedUpstream)

	// Filter by text + allow decision -> hydrates ChannelName and SubmittedUpstream=true.
	textItems, textTotal, err := SearchModelAuditDataLookup(ModelAuditDataLookupFilter{
		DataType:     "text",
		SyncDecision: "allow",
	}, 1, 20)
	require.NoError(t, err)
	assert.Equal(t, int64(1), textTotal)
	require.Len(t, textItems, 1)
	assert.Equal(t, "OpenAI Primary", textItems[0].ChannelName)
	assert.True(t, textItems[0].SubmittedUpstream)
	assert.Equal(t, "claude-3-5-sonnet-20241022", textItems[0].ActualModel)

	// Unified "all" returns both artifact(s) and text events ordered newest-first.
	allItems, allTotal, err := SearchModelAuditDataLookup(ModelAuditDataLookupFilter{DataType: "all"}, 1, 20)
	require.NoError(t, err)
	assert.Equal(t, int64(3), allTotal)
	require.Len(t, allItems, 3)
	assert.Equal(t, int64(3000), allItems[0].CreatedAt)

	// Runtime settings roundtrip & secret masking.
	cfg := DefaultModelAuditSettings()
	cfg.EncryptStoredData = false
	cfg.EventRetentionDays = 45
	cfg.ArtifactTTLDays = 15
	cfg.AlertWebhookEnabled = true
	cfg.AlertWebhookType = "feishu"
	cfg.AlertWebhookURL = "https://open.feishu.cn/open-apis/bot/v2/hook/demo"
	cfg.AlertWebhookSecret = "my-top-secret"
	_, err = SaveModelAuditSettings(cfg)
	require.NoError(t, err)

	loadedCfg := GetModelAuditSettings()
	assert.False(t, loadedCfg.EncryptStoredData)
	assert.Equal(t, 45, loadedCfg.EventRetentionDays)
	assert.Equal(t, 15, loadedCfg.ArtifactTTLDays)
	assert.Equal(t, "feishu", loadedCfg.AlertWebhookType)
	assert.Equal(t, "my-top-secret", loadedCfg.AlertWebhookSecret)

	sanitized := loadedCfg.SanitizedForAPI()
	assert.Empty(t, sanitized.AlertWebhookSecret)
	assert.True(t, sanitized.AlertWebhookSecretConfigured)
}
