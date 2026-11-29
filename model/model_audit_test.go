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
