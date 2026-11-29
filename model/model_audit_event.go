package model

import (
	"fmt"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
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
	Encrypted      bool   `json:"encrypted"`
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
	IsSensitive   bool   `json:"is_sensitive"`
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

type ModelAuditEventFilter struct {
	UserId       int
	TokenId      int
	ModelName    string
	SyncDecision string
	RiskLevel    string
	StartTime    int64
	EndTime      int64
}

type ModelAuditOverview struct {
	TotalEvents   int64   `json:"total_events"`
	BlockedCount  int64   `json:"blocked_count"`
	RedactedCount int64   `json:"redacted_count"`
	OpenAlerts    int64   `json:"open_alerts"`
	AvgLatencyMs  float64 `json:"avg_latency_ms"`
}

func ListModelAuditEvents(f ModelAuditEventFilter, page, pageSize int) ([]ModelAuditEvent, int64, error) {
	if LOG_DB == nil {
		return nil, 0, nil
	}
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	q := LOG_DB.Model(&ModelAuditEvent{})
	if f.UserId > 0 {
		q = q.Where("user_id = ?", f.UserId)
	}
	if f.TokenId > 0 {
		q = q.Where("token_id = ?", f.TokenId)
	}
	if f.ModelName != "" {
		q = q.Where("model_name = ?", f.ModelName)
	}
	if f.SyncDecision != "" {
		q = q.Where("sync_decision = ?", f.SyncDecision)
	}
	if f.RiskLevel != "" {
		q = q.Where("risk_level = ?", f.RiskLevel)
	}
	if f.StartTime > 0 {
		q = q.Where("created_at >= ?", f.StartTime)
	}
	if f.EndTime > 0 {
		q = q.Where("created_at <= ?", f.EndTime)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []ModelAuditEvent
	err := q.Order("created_at desc").Limit(pageSize).Offset((page - 1) * pageSize).Find(&items).Error
	return items, total, err
}

func GetModelAuditEventByID(eventID string) (*ModelAuditEvent, error) {
	if LOG_DB == nil {
		return nil, fmt.Errorf("log database unavailable")
	}
	var ev ModelAuditEvent
	if err := LOG_DB.Where("event_id = ?", eventID).First(&ev).Error; err != nil {
		return nil, err
	}
	return &ev, nil
}

func ListModelAuditEventArtifacts(eventID string) ([]ModelAuditArtifact, error) {
	if DB == nil {
		return nil, nil
	}
	var artifacts []ModelAuditArtifact
	err := DB.Where("event_id = ?", eventID).Order("id asc").Find(&artifacts).Error
	return artifacts, err
}

func GetModelAuditArtifactAndBlob(artifactID string) (*ModelAuditArtifact, *ModelAuditBlob, error) {
	var art ModelAuditArtifact
	if err := DB.Where("artifact_id = ?", artifactID).First(&art).Error; err != nil {
		return nil, nil, err
	}
	var blob ModelAuditBlob
	if err := DB.Where("sha256 = ?", art.Sha256).First(&blob).Error; err != nil {
		return &art, nil, err
	}
	return &art, &blob, nil
}

func GetModelAuditOverview(sinceUnix int64) (ModelAuditOverview, error) {
	var out ModelAuditOverview
	if LOG_DB != nil {
		base := LOG_DB.Model(&ModelAuditEvent{})
		if sinceUnix > 0 {
			base = base.Where("created_at >= ?", sinceUnix)
		}
		if err := base.Count(&out.TotalEvents).Error; err != nil {
			return out, err
		}
		_ = base.Session(&gorm.Session{}).Where("sync_decision IN ?", []string{"block", "truncate"}).Count(&out.BlockedCount).Error
		_ = base.Session(&gorm.Session{}).Where("sync_decision = ?", "redact").Count(&out.RedactedCount).Error
		var avg struct{ Avg float64 }
		_ = base.Session(&gorm.Session{}).Select("COALESCE(AVG(latency_ms), 0) AS avg").Scan(&avg).Error
		out.AvgLatencyMs = avg.Avg
	}
	if DB != nil {
		_ = DB.Model(&ModelAuditAlert{}).Where("status = ?", "open").Count(&out.OpenAlerts).Error
	}
	return out, nil
}

func ListModelAuditAlerts(status string, page, pageSize int) ([]ModelAuditAlert, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	q := DB.Model(&ModelAuditAlert{})
	if status != "" {
		q = q.Where("status = ?", status)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var alerts []ModelAuditAlert
	err := q.Order("id desc").Limit(pageSize).Offset((page - 1) * pageSize).Find(&alerts).Error
	return alerts, total, err
}

func UpdateModelAuditAlertStatus(id int, status, reviewNote string, reviewerID int) error {
	switch status {
	case "open", "ack", "resolved", "false_positive":
	default:
		return fmt.Errorf("invalid alert status")
	}
	return DB.Model(&ModelAuditAlert{}).Where("id = ?", id).Updates(map[string]any{
		"status":      status,
		"review_note": reviewNote,
		"reviewer_id": reviewerID,
		"updated_at":  common.GetTimestamp(),
	}).Error
}

type ModelAuditBreakdownItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type ModelAuditOverviewBreakdown struct {
	ByDecision []ModelAuditBreakdownItem `json:"by_decision"`
	ByRisk     []ModelAuditBreakdownItem `json:"by_risk"`
	ByModel    []ModelAuditBreakdownItem `json:"by_model"`
}

func GetModelAuditOverviewBreakdown(sinceUnix int64) ModelAuditOverviewBreakdown {
	var out ModelAuditOverviewBreakdown
	if LOG_DB == nil {
		return out
	}
	base := LOG_DB.Model(&ModelAuditEvent{})
	if sinceUnix > 0 {
		base = base.Where("created_at >= ?", sinceUnix)
	}
	_ = base.Session(&gorm.Session{}).
		Select("sync_decision AS name, COUNT(*) AS count").
		Group("sync_decision").
		Order("count desc").
		Limit(10).
		Scan(&out.ByDecision).Error
	_ = base.Session(&gorm.Session{}).
		Select("risk_level AS name, COUNT(*) AS count").
		Group("risk_level").
		Order("count desc").
		Limit(10).
		Scan(&out.ByRisk).Error
	_ = base.Session(&gorm.Session{}).
		Select("model_name AS name, COUNT(*) AS count").
		Group("model_name").
		Order("count desc").
		Limit(8).
		Scan(&out.ByModel).Error
	return out
}

func ListRecentModelAuditAdminLogs(limit int) ([]AuditLog, error) {
	if LOG_DB == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var logs []AuditLog
	err := LOG_DB.Where("action LIKE ?", "model_audit.%").Order("created_at desc").Limit(limit).Find(&logs).Error
	return logs, err
}
