package model

import (
	"fmt"

	"github.com/QuantumNous/new-api/common"
)

// ModelAuditEvent records the single final audit outcome of a model request.
// Stored in LOG_DB (supports SQLite/MySQL/PostgreSQL and ClickHouse MergeTree).
type ModelAuditEvent struct {
	Id                int    `json:"id" gorm:"primaryKey;autoIncrement"`
	EventId           string `json:"event_id" gorm:"type:varchar(64);uniqueIndex"`
	RequestId         string `json:"request_id" gorm:"type:varchar(64);index"`
	CreatedAt         int64  `json:"created_at" gorm:"type:bigint;index:idx_ma_event_time"`
	UserId            int    `json:"user_id" gorm:"index"`
	Username          string `json:"username" gorm:"type:varchar(64);index"`
	TokenId           int    `json:"token_id" gorm:"index"`
	GroupName         string `json:"group_name" gorm:"type:varchar(64);index"`
	AuditDepartment   string `json:"audit_department" gorm:"type:varchar(64);index"`
	ModelName         string `json:"model_name" gorm:"type:varchar(128);index"`
	ActualModel       string `json:"actual_model" gorm:"type:varchar(128)"`
	ChannelId         int    `json:"channel_id" gorm:"index"`
	AttemptedChannels string `json:"attempted_channels" gorm:"type:varchar(255)"`
	ClientIp          string `json:"client_ip" gorm:"type:varchar(64)"`
	PolicyId          int    `json:"policy_id" gorm:"index"`
	SyncDecision      string `json:"sync_decision" gorm:"type:varchar(24);index"`  // allow, redact, block, truncate, bypass
	AsyncDecision     string `json:"async_decision" gorm:"type:varchar(24);index"` // none, clean, flag, alert
	RiskLevel         string `json:"risk_level" gorm:"type:varchar(16);index"`     // none, low, medium, high, critical
	HitCategories     string `json:"hit_categories" gorm:"type:varchar(255)"`
	HitRulesJson      string `json:"hit_rules_json" gorm:"type:text"`
	PromptTokens      int    `json:"prompt_tokens"`
	CompletionTokens  int    `json:"completion_tokens"`
	Quota             int    `json:"quota"`
	LatencyMs         int    `json:"latency_ms"`
	InputSnippet      string `json:"input_snippet" gorm:"type:text"`
	OutputSnippet     string `json:"output_snippet" gorm:"type:text"`
	KeyVersion        int    `json:"key_version" gorm:"default:1"`
	PayloadEnc        string `json:"-" gorm:"type:mediumtext"`
}

// ModelAuditBlob stores deduplicated binary attachment entities keyed by SHA-256.
// GC only removes blobs where MaxExpiresAt < now and no active artifacts reference them.
type ModelAuditBlob struct {
	Sha256         string `json:"sha256" gorm:"type:varchar(64);primaryKey"`
	MimeType       string `json:"mime_type" gorm:"type:varchar(128)"`
	SizeBytes      int64  `json:"size_bytes"`
	StorageBackend string `json:"storage_backend" gorm:"type:varchar(16);not null"` // local, s3
	ObjectKey      string `json:"object_key" gorm:"type:varchar(512);not null"`
	Encrypted      bool   `json:"encrypted" gorm:"default:true"`
	KeyVersion     int    `json:"key_version" gorm:"default:1"`
	MaxExpiresAt   int64  `json:"max_expires_at" gorm:"type:bigint;index"`
	CreatedAt      int64  `json:"created_at" gorm:"type:bigint"`
}

// ModelAuditArtifact links an audit event to a deduplicated multimodal blob.
type ModelAuditArtifact struct {
	Id            int    `json:"id" gorm:"primaryKey;autoIncrement"`
	ArtifactId    string `json:"artifact_id" gorm:"type:varchar(64);uniqueIndex"`
	EventId       string `json:"event_id" gorm:"type:varchar(64);index"`
	RequestId     string `json:"request_id" gorm:"type:varchar(64);index"`
	Direction     string `json:"direction" gorm:"type:varchar(16)"`  // input, output
	MediaType     string `json:"media_type" gorm:"type:varchar(16)"` // image, audio, video, file
	MimeType      string `json:"mime_type" gorm:"type:varchar(128)"`
	Filename      string `json:"filename" gorm:"type:varchar(255)"`
	SizeBytes     int64  `json:"size_bytes"`
	Sha256        string `json:"sha256" gorm:"type:varchar(64);index"`
	ExtractedText string `json:"extracted_text" gorm:"type:text"`
	IsSensitive   bool   `json:"is_sensitive" gorm:"default:false"`
	ExpiresAt     int64  `json:"expires_at" gorm:"type:bigint;index"`
	CreatedAt     int64  `json:"created_at" gorm:"type:bigint"`
}

// ModelAuditAlert tracks high-risk compliance and anomaly alerts for review.
type ModelAuditAlert struct {
	Id            int    `json:"id" gorm:"primaryKey;autoIncrement"`
	EventId       string `json:"event_id" gorm:"type:varchar(64);index"`
	AlertType     string `json:"alert_type" gorm:"type:varchar(32);index"` // compliance_high, privilege_violation, cost_spike, key_abuse
	Severity      string `json:"severity" gorm:"type:varchar(16);index"`   // medium, high, critical
	Status        string `json:"status" gorm:"type:varchar(24);index"`     // open, ack, resolved, false_positive
	TargetUserId  int    `json:"target_user_id" gorm:"index"`
	TargetTokenId int    `json:"target_token_id" gorm:"index"`
	Summary       string `json:"summary" gorm:"type:text"`
	ReviewerId    int    `json:"reviewer_id" gorm:"default:0"`
	ReviewNote    string `json:"review_note" gorm:"type:text"`
	NotifiedAt    int64  `json:"notified_at" gorm:"type:bigint;default:0"`
	CreatedAt     int64  `json:"created_at" gorm:"type:bigint;index"`
	UpdatedAt     int64  `json:"updated_at" gorm:"type:bigint"`
}

// MigrateModelAuditEvents migrates model_audit_events in LOG_DB, supporting
// both GORM relational log databases and ClickHouse MergeTree.
func MigrateModelAuditEvents() error {
	if LOG_DB == nil {
		return nil
	}
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		ttlDays := clickHouseLogTTLDays()
		sql := fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS model_audit_events (
	event_id String DEFAULT '',
	request_id String DEFAULT '',
	created_at Int64 DEFAULT 0,
	user_id Int32 DEFAULT 0,
	username String DEFAULT '',
	token_id Int32 DEFAULT 0,
	group_name String DEFAULT '',
	audit_department String DEFAULT '',
	model_name String DEFAULT '',
	actual_model String DEFAULT '',
	channel_id Int32 DEFAULT 0,
	attempted_channels String DEFAULT '',
	client_ip String DEFAULT '',
	policy_id Int32 DEFAULT 0,
	sync_decision String DEFAULT '',
	async_decision String DEFAULT '',
	risk_level String DEFAULT '',
	hit_categories String DEFAULT '',
	hit_rules_json String DEFAULT '',
	prompt_tokens Int32 DEFAULT 0,
	completion_tokens Int32 DEFAULT 0,
	quota Int32 DEFAULT 0,
	latency_ms Int32 DEFAULT 0,
	input_snippet String DEFAULT '',
	output_snippet String DEFAULT '',
	key_version Int32 DEFAULT 1,
	payload_enc String DEFAULT ''
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(toDateTime(created_at))
ORDER BY (created_at, event_id)%s`, clickHouseLogTTLClause(ttlDays))
		return LOG_DB.Exec(sql).Error
	}
	return LOG_DB.AutoMigrate(&ModelAuditEvent{})
}
