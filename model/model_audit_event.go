package model

import (
	"fmt"
	"sort"
	"strings"
	"time"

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
	// No explicit type: MySQL needs longtext while PostgreSQL has no mediumtext.
	PayloadEnc string `json:"-"`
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
		// Audit events follow the audit feature's own retention setting rather
		// than the generic usage-log TTL.
		ttlDays := GetModelAuditSettings().EventRetentionDays
		if ttlDays <= 0 {
			ttlDays = 90
		}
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
		if err := LOG_DB.Exec(sql).Error; err != nil {
			return err
		}
		// Keep an existing table aligned when the retention setting changed;
		// CREATE TABLE IF NOT EXISTS never updates its TTL.
		alter := fmt.Sprintf("ALTER TABLE model_audit_events MODIFY TTL toDateTime(created_at) + INTERVAL %d DAY DELETE", ttlDays)
		return LOG_DB.Exec(alter).Error
	}
	return LOG_DB.AutoMigrate(&ModelAuditEvent{})
}

type ModelAuditEventFilter struct {
	UserId          int
	TokenId         int
	ModelName       string
	SyncDecision    string
	RiskLevel       string
	AuditDepartment string
	StartTime       int64
	EndTime         int64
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
	if dept := strings.TrimSpace(f.AuditDepartment); dept != "" {
		q = q.Where("LOWER(audit_department) LIKE ?", "%"+strings.ToLower(dept)+"%")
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
	// Take does not add ORDER BY <primary key>; the ClickHouse table has no id column.
	if err := LOG_DB.Where("event_id = ?", eventID).Take(&ev).Error; err != nil {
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

type ModelAuditSankeyLink struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Value  int64  `json:"value"`
}

type ModelAuditHeatmapCell struct {
	Hour      string `json:"hour"`
	RiskLevel string `json:"risk_level"`
	Count     int64  `json:"count"`
}

type ModelAuditRiskSubject struct {
	UserId       int    `json:"user_id"`
	Username     string `json:"username"`
	TokenId      int    `json:"token_id"`
	RiskEvents   int64  `json:"risk_events"`
	BlockedCount int64  `json:"blocked_count"`
}

type ModelAuditOverviewBreakdown struct {
	ByDecision        []ModelAuditBreakdownItem `json:"by_decision"`
	ByRisk            []ModelAuditBreakdownItem `json:"by_risk"`
	ByModel           []ModelAuditBreakdownItem `json:"by_model"`
	FlowSankey        []ModelAuditSankeyLink    `json:"flow_sankey"`
	HourlyRiskHeatmap []ModelAuditHeatmapCell   `json:"hourly_risk_heatmap"`
	TopRiskSubjects   []ModelAuditRiskSubject   `json:"top_risk_subjects"`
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

	var recent []ModelAuditEvent
	if err := base.Session(&gorm.Session{}).
		Select("created_at, user_id, username, token_id, group_name, audit_department, model_name, sync_decision, risk_level").
		Order("created_at desc").
		Limit(5000).
		Find(&recent).Error; err == nil {
		buildOverviewAnalytics(&out, recent)
	}
	return out
}

func buildOverviewAnalytics(out *ModelAuditOverviewBreakdown, events []ModelAuditEvent) {
	type linkKey struct{ src, dst string }
	type heatKey struct{ hour, risk string }
	type subjKey struct{ uid, tid int }

	links := make(map[linkKey]int64)
	heat := make(map[heatKey]int64)
	subjects := make(map[subjKey]*ModelAuditRiskSubject)

	for _, ev := range events {
		dept := ev.AuditDepartment
		if dept == "" {
			dept = ev.GroupName
		}
		if dept == "" {
			dept = "default"
		}
		modelName := ev.ModelName
		if modelName == "" {
			modelName = "unknown"
		}
		decision := ev.SyncDecision
		if decision == "" {
			decision = "allow"
		}
		links[linkKey{"group:" + dept, "model:" + modelName}]++
		links[linkKey{"model:" + modelName, "decision:" + decision}]++

		risk := ev.RiskLevel
		if risk == "" {
			risk = "none"
		}
		if ev.CreatedAt > 0 {
			hourLabel := time.Unix(ev.CreatedAt, 0).Format("15:00")
			heat[heatKey{hourLabel, risk}]++
		}
		if risk != "none" || decision == "block" || decision == "truncate" {
			sk := subjKey{ev.UserId, ev.TokenId}
			entry := subjects[sk]
			if entry == nil {
				entry = &ModelAuditRiskSubject{
					UserId:   ev.UserId,
					Username: ev.Username,
					TokenId:  ev.TokenId,
				}
				subjects[sk] = entry
			}
			entry.RiskEvents++
			if decision == "block" || decision == "truncate" {
				entry.BlockedCount++
			}
		}
	}

	out.FlowSankey = make([]ModelAuditSankeyLink, 0, len(links))
	for k, val := range links {
		out.FlowSankey = append(out.FlowSankey, ModelAuditSankeyLink{
			Source: k.src,
			Target: k.dst,
			Value:  val,
		})
	}
	sort.Slice(out.FlowSankey, func(i, j int) bool {
		if out.FlowSankey[i].Value != out.FlowSankey[j].Value {
			return out.FlowSankey[i].Value > out.FlowSankey[j].Value
		}
		return out.FlowSankey[i].Source < out.FlowSankey[j].Source
	})
	if len(out.FlowSankey) > 40 {
		out.FlowSankey = out.FlowSankey[:40]
	}

	out.HourlyRiskHeatmap = make([]ModelAuditHeatmapCell, 0, len(heat))
	for k, cnt := range heat {
		out.HourlyRiskHeatmap = append(out.HourlyRiskHeatmap, ModelAuditHeatmapCell{
			Hour:      k.hour,
			RiskLevel: k.risk,
			Count:     cnt,
		})
	}
	sort.Slice(out.HourlyRiskHeatmap, func(i, j int) bool {
		if out.HourlyRiskHeatmap[i].Hour != out.HourlyRiskHeatmap[j].Hour {
			return out.HourlyRiskHeatmap[i].Hour < out.HourlyRiskHeatmap[j].Hour
		}
		return out.HourlyRiskHeatmap[i].RiskLevel < out.HourlyRiskHeatmap[j].RiskLevel
	})

	out.TopRiskSubjects = make([]ModelAuditRiskSubject, 0, len(subjects))
	for _, item := range subjects {
		out.TopRiskSubjects = append(out.TopRiskSubjects, *item)
	}
	sort.Slice(out.TopRiskSubjects, func(i, j int) bool {
		if out.TopRiskSubjects[i].BlockedCount != out.TopRiskSubjects[j].BlockedCount {
			return out.TopRiskSubjects[i].BlockedCount > out.TopRiskSubjects[j].BlockedCount
		}
		return out.TopRiskSubjects[i].RiskEvents > out.TopRiskSubjects[j].RiskEvents
	})
	if len(out.TopRiskSubjects) > 10 {
		out.TopRiskSubjects = out.TopRiskSubjects[:10]
	}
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

type ModelAuditDataLookupFilter struct {
	DataType        string
	Direction       string
	Keyword         string
	UserId          int
	AuditDepartment string
	ModelName       string
	SyncDecision    string
	StartTime       int64
	EndTime         int64
}

type ModelAuditDataLookupItem struct {
	ItemId            string `json:"item_id"`
	Kind              string `json:"kind"`      // artifact, text
	DataType          string `json:"data_type"` // image, file, audio, video, text
	ArtifactId        string `json:"artifact_id,omitempty"`
	EventId           string `json:"event_id"`
	RequestId         string `json:"request_id"`
	Direction         string `json:"direction"`
	MimeType          string `json:"mime_type"`
	Filename          string `json:"filename"`
	SizeBytes         int64  `json:"size_bytes"`
	Sha256            string `json:"sha256,omitempty"`
	ExtractedText     string `json:"extracted_text,omitempty"`
	IsSensitive       bool   `json:"is_sensitive"`
	StorageBackend    string `json:"storage_backend,omitempty"`
	Encrypted         bool   `json:"encrypted"`
	KeyVersion        int    `json:"key_version"`
	ExpiresAt         int64  `json:"expires_at"`
	CreatedAt         int64  `json:"created_at"`
	UserId            int    `json:"user_id"`
	Username          string `json:"username"`
	TokenId           int    `json:"token_id"`
	TokenName         string `json:"token_name,omitempty"`
	GroupName         string `json:"group_name"`
	AuditDepartment   string `json:"audit_department"`
	ClientIp          string `json:"client_ip"`
	PolicyId          int    `json:"policy_id"`
	PolicyName        string `json:"policy_name,omitempty"`
	SyncDecision      string `json:"sync_decision"`
	AsyncDecision     string `json:"async_decision"`
	RiskLevel         string `json:"risk_level"`
	HitCategories     string `json:"hit_categories"`
	HitRulesJson      string `json:"hit_rules_json"`
	ModelName         string `json:"model_name"`
	ActualModel       string `json:"actual_model"`
	ChannelId         int    `json:"channel_id"`
	ChannelName       string `json:"channel_name,omitempty"`
	AttemptedChannels string `json:"attempted_channels"`
	SubmittedUpstream bool   `json:"submitted_upstream"`
	PromptTokens      int    `json:"prompt_tokens"`
	CompletionTokens  int    `json:"completion_tokens"`
	Quota             int    `json:"quota"`
	LatencyMs         int    `json:"latency_ms"`
	InputSnippet      string `json:"input_snippet"`
	OutputSnippet     string `json:"output_snippet"`
}

func buildDataLookupEventQuery(f ModelAuditDataLookupFilter, keyword string) *gorm.DB {
	q := LOG_DB.Model(&ModelAuditEvent{})
	if f.UserId > 0 {
		q = q.Where("user_id = ?", f.UserId)
	}
	if dept := strings.TrimSpace(f.AuditDepartment); dept != "" {
		q = q.Where("LOWER(audit_department) LIKE ?", "%"+strings.ToLower(dept)+"%")
	}
	if m := strings.TrimSpace(f.ModelName); m != "" {
		like := "%" + strings.ToLower(m) + "%"
		q = q.Where("(LOWER(model_name) LIKE ? OR LOWER(actual_model) LIKE ?)", like, like)
	}
	if f.SyncDecision != "" && f.SyncDecision != "all" {
		q = q.Where("sync_decision = ?", f.SyncDecision)
	}
	if f.StartTime > 0 {
		q = q.Where("created_at >= ?", f.StartTime)
	}
	if f.EndTime > 0 {
		q = q.Where("created_at <= ?", f.EndTime)
	}
	if keyword != "" {
		like := "%" + strings.ToLower(keyword) + "%"
		// Snippets are masked at rest, so keyword search covers metadata only.
		q = q.Where("(LOWER(username) LIKE ? OR LOWER(event_id) LIKE ? OR LOWER(request_id) LIKE ? OR LOWER(audit_department) LIKE ? OR LOWER(model_name) LIKE ? OR LOWER(actual_model) LIKE ? OR LOWER(hit_categories) LIKE ?)",
			like, like, like, like, like, like, like)
	}
	return q
}

func applyEventToLookupItem(item *ModelAuditDataLookupItem, ev ModelAuditEvent) {
	item.UserId = ev.UserId
	item.Username = ev.Username
	item.TokenId = ev.TokenId
	item.GroupName = ev.GroupName
	item.AuditDepartment = ev.AuditDepartment
	item.ClientIp = ev.ClientIp
	item.PolicyId = ev.PolicyId
	item.SyncDecision = ev.SyncDecision
	item.AsyncDecision = ev.AsyncDecision
	item.RiskLevel = ev.RiskLevel
	item.HitCategories = ev.HitCategories
	item.HitRulesJson = ev.HitRulesJson
	item.ModelName = ev.ModelName
	item.ActualModel = ev.ActualModel
	item.ChannelId = ev.ChannelId
	item.AttemptedChannels = ev.AttemptedChannels
	item.SubmittedUpstream = ev.SyncDecision != "block" && ev.SyncDecision != ""
	item.PromptTokens = ev.PromptTokens
	item.CompletionTokens = ev.CompletionTokens
	item.Quota = ev.Quota
	item.LatencyMs = ev.LatencyMs
	item.InputSnippet = ev.InputSnippet
	item.OutputSnippet = ev.OutputSnippet
	if item.KeyVersion == 0 {
		item.KeyVersion = ev.KeyVersion
	}
}

func textForDirection(ev ModelAuditEvent, dir string) string {
	if dir == "output" {
		return ev.OutputSnippet
	}
	return ev.InputSnippet
}

func hydrateDataLookupItems(items []ModelAuditDataLookupItem) {
	if len(items) == 0 {
		return
	}

	eventIDSet := make(map[string]struct{})
	shaSet := make(map[string]struct{})
	for _, it := range items {
		if it.Kind == "artifact" && it.EventId != "" {
			eventIDSet[it.EventId] = struct{}{}
		}
		if it.Sha256 != "" {
			shaSet[it.Sha256] = struct{}{}
		}
	}

	if len(eventIDSet) > 0 && LOG_DB != nil {
		eventIDs := make([]string, 0, len(eventIDSet))
		for id := range eventIDSet {
			eventIDs = append(eventIDs, id)
		}
		var events []ModelAuditEvent
		if err := LOG_DB.Where("event_id IN ?", eventIDs).Find(&events).Error; err == nil {
			evByID := make(map[string]ModelAuditEvent, len(events))
			for _, ev := range events {
				evByID[ev.EventId] = ev
			}
			for i := range items {
				if items[i].Kind == "artifact" {
					if ev, ok := evByID[items[i].EventId]; ok {
						applyEventToLookupItem(&items[i], ev)
					}
				}
			}
		}
	}

	if DB == nil {
		return
	}

	if len(shaSet) > 0 {
		shas := make([]string, 0, len(shaSet))
		for s := range shaSet {
			shas = append(shas, s)
		}
		var blobs []ModelAuditBlob
		if err := DB.Where("sha256 IN ?", shas).Find(&blobs).Error; err == nil {
			blobBySHA := make(map[string]ModelAuditBlob, len(blobs))
			for _, b := range blobs {
				blobBySHA[b.Sha256] = b
			}
			for i := range items {
				if b, ok := blobBySHA[items[i].Sha256]; ok {
					items[i].StorageBackend = b.StorageBackend
					items[i].Encrypted = b.Encrypted
					items[i].KeyVersion = b.KeyVersion
				}
			}
		}
	}

	userIDSet := make(map[int]struct{})
	tokenIDSet := make(map[int]struct{})
	policyIDSet := make(map[int]struct{})
	channelIDSet := make(map[int]struct{})
	for _, it := range items {
		if it.UserId > 0 {
			userIDSet[it.UserId] = struct{}{}
		}
		if it.TokenId > 0 {
			tokenIDSet[it.TokenId] = struct{}{}
		}
		if it.PolicyId > 0 {
			policyIDSet[it.PolicyId] = struct{}{}
		}
		if it.ChannelId > 0 {
			channelIDSet[it.ChannelId] = struct{}{}
		}
	}

	userMap := make(map[int]User)
	if len(userIDSet) > 0 {
		ids := make([]int, 0, len(userIDSet))
		for id := range userIDSet {
			ids = append(ids, id)
		}
		var users []User
		if err := DB.Select("id, username, "+commonGroupCol+", audit_department").Where("id IN ?", ids).Find(&users).Error; err == nil {
			for _, u := range users {
				userMap[u.Id] = u
			}
		}
	}

	tokenMap := make(map[int]string)
	if len(tokenIDSet) > 0 {
		ids := make([]int, 0, len(tokenIDSet))
		for id := range tokenIDSet {
			ids = append(ids, id)
		}
		var tokens []Token
		if err := DB.Select("id, name").Where("id IN ?", ids).Find(&tokens).Error; err == nil {
			for _, tok := range tokens {
				tokenMap[tok.Id] = tok.Name
			}
		}
	}

	policyMap := make(map[int]string)
	if len(policyIDSet) > 0 {
		ids := make([]int, 0, len(policyIDSet))
		for id := range policyIDSet {
			ids = append(ids, id)
		}
		var policies []ModelAuditPolicy
		if err := DB.Select("id, name").Where("id IN ?", ids).Find(&policies).Error; err == nil {
			for _, p := range policies {
				policyMap[p.Id] = p.Name
			}
		}
	}

	channelMap := make(map[int]string)
	if len(channelIDSet) > 0 {
		ids := make([]int, 0, len(channelIDSet))
		for id := range channelIDSet {
			ids = append(ids, id)
		}
		var channels []Channel
		if err := DB.Select("id, name").Where("id IN ?", ids).Find(&channels).Error; err == nil {
			for _, ch := range channels {
				channelMap[ch.Id] = ch.Name
			}
		}
	}

	for i := range items {
		if u, ok := userMap[items[i].UserId]; ok {
			if items[i].Username == "" {
				items[i].Username = u.Username
			}
			if items[i].GroupName == "" {
				items[i].GroupName = u.Group
			}
			if items[i].AuditDepartment == "" {
				items[i].AuditDepartment = u.AuditDepartment
			}
		}
		if name, ok := tokenMap[items[i].TokenId]; ok {
			items[i].TokenName = name
		}
		if name, ok := policyMap[items[i].PolicyId]; ok {
			items[i].PolicyName = name
		}
		if name, ok := channelMap[items[i].ChannelId]; ok {
			items[i].ChannelName = name
		}
	}
}

// SearchModelAuditDataLookup searches uploaded multimodal artifacts and captured
// text interactions across DB and LOG_DB, hydrating uploader, department, policy,
// routing, and upstream submission status for compliance forensics.
func SearchModelAuditDataLookup(f ModelAuditDataLookupFilter, page, pageSize int) ([]ModelAuditDataLookupItem, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	dataType := strings.ToLower(strings.TrimSpace(f.DataType))
	if dataType == "" {
		dataType = "all"
	}
	keyword := strings.TrimSpace(f.Keyword)
	hasEventScope := f.UserId > 0 ||
		strings.TrimSpace(f.AuditDepartment) != "" ||
		strings.TrimSpace(f.ModelName) != "" ||
		(f.SyncDecision != "" && f.SyncDecision != "all")

	// Pre-resolve matching event IDs when event-level provenance filters are provided.
	var scopedEventIDs []string
	if hasEventScope && dataType != "text" {
		if LOG_DB == nil {
			return nil, 0, nil
		}
		evQ := buildDataLookupEventQuery(f, "")
		if err := evQ.Order("created_at desc").Limit(1000).Pluck("event_id", &scopedEventIDs).Error; err != nil {
			return nil, 0, err
		}
	}

	queryArtifacts := func(limit, offset int) ([]ModelAuditDataLookupItem, int64, error) {
		if DB == nil || dataType == "text" {
			return nil, 0, nil
		}
		if hasEventScope && len(scopedEventIDs) == 0 {
			return nil, 0, nil
		}
		q := DB.Model(&ModelAuditArtifact{})
		if dataType != "all" {
			q = q.Where("media_type = ?", dataType)
		}
		if f.Direction != "" && f.Direction != "all" {
			q = q.Where("direction = ?", f.Direction)
		}
		if f.StartTime > 0 {
			q = q.Where("created_at >= ?", f.StartTime)
		}
		if f.EndTime > 0 {
			q = q.Where("created_at <= ?", f.EndTime)
		}
		if len(scopedEventIDs) > 0 {
			q = q.Where("event_id IN ?", scopedEventIDs)
		}
		if keyword != "" {
			like := "%" + strings.ToLower(keyword) + "%"
			q = q.Where("(LOWER(filename) LIKE ? OR LOWER(sha256) LIKE ? OR LOWER(artifact_id) LIKE ? OR LOWER(event_id) LIKE ?)",
				like, like, like, like)
		}
		var total int64
		if err := q.Count(&total).Error; err != nil {
			return nil, 0, err
		}
		var arts []ModelAuditArtifact
		if err := q.Order("created_at desc, artifact_id desc").Limit(limit).Offset(offset).Find(&arts).Error; err != nil {
			return nil, 0, err
		}
		out := make([]ModelAuditDataLookupItem, 0, len(arts))
		for _, a := range arts {
			out = append(out, ModelAuditDataLookupItem{
				ItemId:        a.ArtifactId,
				Kind:          "artifact",
				DataType:      a.MediaType,
				ArtifactId:    a.ArtifactId,
				EventId:       a.EventId,
				RequestId:     a.RequestId,
				Direction:     a.Direction,
				MimeType:      a.MimeType,
				Filename:      a.Filename,
				SizeBytes:     a.SizeBytes,
				Sha256:        a.Sha256,
				ExtractedText: a.ExtractedText,
				IsSensitive:   a.IsSensitive,
				ExpiresAt:     a.ExpiresAt,
				CreatedAt:     a.CreatedAt,
			})
		}
		return out, total, nil
	}

	queryTextEvents := func(limit, offset int) ([]ModelAuditDataLookupItem, int64, error) {
		if LOG_DB == nil || (dataType != "all" && dataType != "text") {
			return nil, 0, nil
		}
		if f.Direction != "" && f.Direction != "all" && f.Direction != "input" && f.Direction != "output" {
			return nil, 0, nil
		}
		q := buildDataLookupEventQuery(f, keyword)
		var total int64
		if err := q.Count(&total).Error; err != nil {
			return nil, 0, err
		}
		var events []ModelAuditEvent
		if err := q.Order("created_at desc, event_id desc").Limit(limit).Offset(offset).Find(&events).Error; err != nil {
			return nil, 0, err
		}
		out := make([]ModelAuditDataLookupItem, 0, len(events))
		for _, ev := range events {
			dir := "input"
			if f.Direction == "output" {
				dir = "output"
			}
			it := ModelAuditDataLookupItem{
				ItemId:        ev.EventId,
				Kind:          "text",
				DataType:      "text",
				EventId:       ev.EventId,
				RequestId:     ev.RequestId,
				Direction:     dir,
				MimeType:      "application/json",
				Filename:      ev.EventId + ".json",
				SizeBytes:     int64(len(ev.InputSnippet) + len(ev.OutputSnippet)),
				IsSensitive:   ev.RiskLevel == "high" || ev.RiskLevel == "critical" || ev.SyncDecision == "block" || ev.SyncDecision == "redact" || ev.SyncDecision == "truncate",
				Encrypted:     ev.PayloadEnc != "",
				KeyVersion:    ev.KeyVersion,
				CreatedAt:     ev.CreatedAt,
				ExtractedText: textForDirection(ev, dir),
			}
			applyEventToLookupItem(&it, ev)
			out = append(out, it)
		}
		return out, total, nil
	}

	var items []ModelAuditDataLookupItem
	var total int64

	if dataType == "all" {
		window := min(page*pageSize, 500)
		artItems, artTotal, err := queryArtifacts(window, 0)
		if err != nil {
			return nil, 0, err
		}
		textItems, textTotal, err := queryTextEvents(window, 0)
		if err != nil {
			return nil, 0, err
		}
		total = artTotal + textTotal
		merged := make([]ModelAuditDataLookupItem, 0, len(artItems)+len(textItems))
		merged = append(merged, artItems...)
		merged = append(merged, textItems...)
		sort.SliceStable(merged, func(i, j int) bool {
			if merged[i].CreatedAt != merged[j].CreatedAt {
				return merged[i].CreatedAt > merged[j].CreatedAt
			}
			if merged[i].Kind != merged[j].Kind {
				return merged[i].Kind == "artifact"
			}
			return merged[i].ItemId < merged[j].ItemId
		})
		start := (page - 1) * pageSize
		if start < len(merged) {
			end := min(start+pageSize, len(merged))
			items = merged[start:end]
		}
	} else if dataType == "text" {
		var err error
		items, total, err = queryTextEvents(pageSize, (page-1)*pageSize)
		if err != nil {
			return nil, 0, err
		}
	} else {
		var err error
		items, total, err = queryArtifacts(pageSize, (page-1)*pageSize)
		if err != nil {
			return nil, 0, err
		}
	}

	hydrateDataLookupItems(items)
	return items, total, nil
}
