/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/

export type GroupBindingMode = 'linked' | 'independent'
export type PolicyTargetType = 'global' | 'role' | 'group' | 'user' | 'token'
export type CaptureMode = 'off' | 'rule_matched' | 'full_traffic' | ''
export type PayloadRetentionMode =
  | 'summary_only'
  | 'sanitized'
  | 'encrypted_raw'
  | ''
export type FailMode = 'fail_open' | 'fail_closed' | ''

export interface ModelAuditPolicy {
  id: number
  name: string
  description: string
  enabled: boolean
  priority: number
  target_type: PolicyTargetType
  target_id: string
  bypass_all: boolean
  audit_only: boolean
  expires_at: number
  scope_json: string
  sync_input_enabled?: boolean | null
  pii_redact_enabled?: boolean | null
  sync_output_enabled?: boolean | null
  async_enabled?: boolean | null
  behavior_enabled?: boolean | null
  capture_mode: CaptureMode
  capture_attachments?: boolean | null
  attachment_max_mb: number
  payload_retention_mode: PayloadRetentionMode
  fail_mode: FailMode
  sample_rate: number
  created_at?: number
  updated_at?: number
}

export type RuleStage = 'ingress' | 'reply' | 'async' | 'behavior'
export type RuleCategory =
  | 'pii'
  | 'compliance'
  | 'injection'
  | 'permission'
  | 'anomaly'
export type RuleDetectorType =
  | 'keyword'
  | 'regex'
  | 'pii'
  | 'openai_mod'
  | 'webhook_mod'
  | 'redis_window'
export type RuleAction =
  | 'shadow'
  | 'log'
  | 'redact'
  | 'block'
  | 'alert'
  | 'disable_token'
export type RuleSeverity = 'low' | 'medium' | 'high' | 'critical'

export interface ModelAuditRule {
  id: number
  policy_id: number
  name: string
  enabled: boolean
  priority: number
  stage: RuleStage
  category: RuleCategory
  detector_type: RuleDetectorType
  wordlist_id: number
  config_json: string
  action: RuleAction
  severity: RuleSeverity
  created_at?: number
  updated_at?: number
}

export interface ModelAuditWordlist {
  id: number
  name: string
  category: string
  match_mode: 'keyword' | 'exact' | 'regex'
  entries_text: string
  version: number
  created_at?: number
  updated_at?: number
}

export interface ModelAuditEvent {
  id: number
  event_id: string
  request_id: string
  created_at: number
  user_id: number
  username: string
  token_id: number
  group_name: string
  audit_department: string
  model_name: string
  actual_model: string
  channel_id: number
  attempted_channels: string
  client_ip: string
  policy_id: number
  sync_decision: string
  async_decision: string
  risk_level: string
  hit_categories: string
  hit_rules_json: string
  prompt_tokens: number
  completion_tokens: number
  quota: number
  latency_ms: number
  input_snippet: string
  output_snippet: string
  key_version: number
}

export interface ModelAuditArtifact {
  id: number
  artifact_id: string
  event_id: string
  request_id: string
  direction: string
  media_type: string
  mime_type: string
  filename: string
  size_bytes: number
  sha256: string
  extracted_text: string
  is_sensitive: boolean
  expires_at: number
  created_at: number
}

export interface ModelAuditEventPayloadResponse {
  event: ModelAuditEvent
  payload: Record<string, unknown> | string | null
  artifacts: ModelAuditArtifact[]
}

export interface ModelAuditAlert {
  id: number
  event_id: string
  alert_type: string
  severity: string
  status: 'open' | 'ack' | 'resolved' | 'false_positive'
  target_user_id: number
  target_token_id: number
  summary: string
  reviewer_id: number
  review_note: string
  notified_at: number
  created_at: number
  updated_at: number
}

export interface EffectivePolicy {
  group_binding_mode: GroupBindingMode
  effective_group_key: string
  matched_policy_ids: number[]
  matched_tiers: string[]
  winning_tier: string
  winning_policy_id: number
  bypass_all: boolean
  audit_only: boolean
  sync_input_enabled: boolean
  pii_redact_enabled: boolean
  sync_output_enabled: boolean
  async_enabled: boolean
  behavior_enabled: boolean
  capture_mode: string
  capture_attachments: boolean
  attachment_max_mb: number
  payload_retention_mode: string
  fail_mode: string
  sample_rate: number
  field_sources: Record<string, string>
}

export interface DryRunHit {
  rule_id: number
  rule_name: string
  stage: string
  category: string
  action: string
  severity: string
  matched: string
}

export interface DryRunResult {
  effective: EffectivePolicy
  decision: string
  sanitized_prompt: string
  hits: DryRunHit[]
  latency_ms: number
}

export interface BreakdownItem {
  name: string
  count: number
}

export interface SankeyLink {
  source: string
  target: string
  value: number
}

export interface HeatmapCell {
  hour: string
  risk_level: string
  count: number
}

export interface RiskSubject {
  user_id: number
  username: string
  token_id: number
  risk_events: number
  blocked_count: number
}

export interface ModelAuditHealthSnapshot {
  storage_backend: string
  queue_backend: string
  disk_used_bytes: number
  disk_max_bytes: number
  disk_usage_ratio: number
  disk_watermark_warn: boolean
  metrics: {
    sync_checks: number
    sync_blocks: number
    sync_redacts: number
    sync_p95_ms: number
    remote_calls: number
    remote_errors: number
    remote_degraded: boolean
    remote_last_error?: string
    remote_last_fail_at?: number
  }
}

export interface ModelAuditOverviewResponse {
  overview: {
    total_events: number
    blocked_count: number
    redacted_count: number
    open_alerts: number
    avg_latency_ms: number
  }
  breakdown: {
    by_decision: BreakdownItem[]
    by_risk: BreakdownItem[]
    by_model: BreakdownItem[]
    flow_sankey?: SankeyLink[]
    hourly_risk_heatmap?: HeatmapCell[]
    top_risk_subjects?: RiskSubject[]
  }
  queue: {
    enqueued: number
    dropped: number
    written: number
    pending: number
    capacity: number
  }
  health?: ModelAuditHealthSnapshot
}

export interface CompliancePreset {
  key: string
  name: string
  description: string
  category: string
  match_mode: string
  policy_name: string
  rule_name: string
  rule_stage: string
  rule_action: string
  rule_severity: string
  capture_mode: string
  retention_mode: string
}

export type DataLookupType =
  | 'all'
  | 'image'
  | 'file'
  | 'audio'
  | 'video'
  | 'text'

export type AlertWebhookType =
  | 'webhook'
  | 'feishu'
  | 'dingtalk'
  | 'wecom'
  | 'slack'

export interface ModelAuditSettings {
  group_binding_mode: GroupBindingMode
  encrypt_stored_data: boolean
  auto_cleanup_enabled: boolean
  event_retention_days: number
  artifact_ttl_days: number
  alert_webhook_enabled: boolean
  alert_webhook_type: AlertWebhookType
  alert_webhook_url: string
  alert_webhook_secret?: string
  alert_webhook_secret_configured: boolean
  clear_alert_webhook_secret?: boolean
  alert_min_severity: RuleSeverity
  alert_email_enabled: boolean
  alert_email_to: string
  report_digest_enabled: boolean
  report_digest_email: string
  report_digest_hours: number
}

export interface TestAlertResult {
  webhook_sent: boolean
  email_sent: boolean
  warnings?: string[]
}

export interface CleanupResult {
  removed_artifacts: number
  removed_events: number
}

export interface ModelAuditDataLookupItem {
  item_id: string
  kind: 'artifact' | 'text'
  data_type: 'image' | 'file' | 'audio' | 'video' | 'text'
  artifact_id?: string
  event_id: string
  request_id: string
  direction: string
  mime_type: string
  filename: string
  size_bytes: number
  sha256?: string
  extracted_text?: string
  is_sensitive: boolean
  storage_backend?: string
  encrypted: boolean
  key_version: number
  expires_at: number
  created_at: number
  user_id: number
  username: string
  token_id: number
  token_name?: string
  group_name: string
  audit_department: string
  client_ip: string
  policy_id: number
  policy_name?: string
  sync_decision: string
  async_decision: string
  risk_level: string
  hit_categories: string
  hit_rules_json: string
  model_name: string
  actual_model: string
  channel_id: number
  channel_name?: string
  attempted_channels: string
  submitted_upstream: boolean
  prompt_tokens: number
  completion_tokens: number
  quota: number
  latency_ms: number
  input_snippet: string
  output_snippet: string
}
