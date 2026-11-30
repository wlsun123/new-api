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
import type { TFunction } from 'i18next'

export const HOURS_LABELS: Record<string, string> = {
  '24': 'Last 24 hours',
  '168': 'Last 7 days',
  '720': 'Last 30 days',
}

export const DECISION_LABELS: Record<string, string> = {
  allow: 'Allow',
  redact: 'Redact',
  block: 'Block',
  truncate: 'Truncate',
  bypass: 'Bypass',
}

export const ASYNC_DECISION_LABELS: Record<string, string> = {
  none: 'None',
  clean: 'Audit Clean',
  flag: 'Flagged',
  alert: 'Alert',
}

export const RISK_LEVEL_LABELS: Record<string, string> = {
  none: 'None',
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
}

export const TARGET_TIER_LABELS: Record<string, string> = {
  default: 'Default',
  global: 'Global',
  role: 'Role',
  group: 'Group',
  user: 'User',
  token: 'Token',
}

export const GROUP_BINDING_MODE_LABELS: Record<string, string> = {
  linked: 'Linked (Billing Group)',
  independent: 'Independent (Audit Dept)',
}

export const CAPTURE_MODE_LABELS: Record<string, string> = {
  off: 'Off',
  rule_matched: 'Rule Matched',
  full_traffic: 'Full Traffic',
}

export const PAYLOAD_RETENTION_LABELS: Record<string, string> = {
  summary_only: 'Summary Only',
  sanitized: 'Sanitized',
  encrypted_raw: 'Encrypted Raw',
}

export const FAIL_MODE_LABELS: Record<string, string> = {
  fail_open: 'Fail Open',
  fail_closed: 'Fail Closed',
}

export const RULE_STAGE_LABELS: Record<string, string> = {
  ingress: 'Ingress',
  reply: 'Reply',
  async: 'Async',
  behavior: 'Behavior',
}

export const RULE_CATEGORY_LABELS: Record<string, string> = {
  compliance: 'Compliance',
  pii: 'PII',
  injection: 'Prompt Injection',
  permission: 'Permission',
  anomaly: 'Anomaly',
  whitelist: 'Whitelist',
}

export const DETECTOR_TYPE_LABELS: Record<string, string> = {
  keyword: 'Keyword',
  regex: 'Regex',
  pii: 'PII Detector',
  openai_mod: 'OpenAI Moderation',
  webhook_mod: 'Webhook Moderation',
  redis_window: 'Redis Window',
}

export const RULE_ACTION_LABELS: Record<string, string> = {
  shadow: 'Shadow',
  log: 'Log',
  redact: 'Redact',
  block: 'Block',
  alert: 'Alert',
  disable_token: 'Disable Token',
}

export const WORDLIST_MATCH_MODE_LABELS: Record<string, string> = {
  keyword: 'Keyword',
  exact: 'Exact',
  regex: 'Regex',
}

export const ALERT_TYPE_LABELS: Record<string, string> = {
  compliance_high: 'High-Risk Compliance',
  privilege_violation: 'Privilege Violation',
  cost_spike: 'Cost Spike',
  key_abuse: 'Key Abuse',
}

export const ALERT_STATUS_LABELS: Record<string, string> = {
  open: 'Alert Open',
  ack: 'Acknowledged',
  resolved: 'Resolved',
  false_positive: 'False Positive',
}

export const ALERT_WEBHOOK_TYPE_LABELS: Record<string, string> = {
  webhook: 'Generic Webhook',
  feishu: 'Feishu (Lark)',
  dingtalk: 'DingTalk',
  wecom: 'WeCom',
  slack: 'Slack',
}

export const MEDIA_TYPE_LABELS: Record<string, string> = {
  image: 'Image',
  audio: 'Audio',
  video: 'Video',
  file: 'File',
  text: 'Text',
}

export const POLICY_FIELD_LABELS: Record<string, string> = {
  bypass_all: 'Bypass All',
  audit_only: 'Audit Only',
  sync_input_enabled: 'Sync Input Guard',
  pii_redact_enabled: 'PII Redaction',
  sync_output_enabled: 'Sync Output Guard',
  async_enabled: 'Async Deep Audit',
  behavior_enabled: 'Behavior Guard',
  capture_mode: 'Capture Mode',
  capture_attachments: 'Capture Attachments',
  attachment_max_mb: 'Max Attachment Size (MB)',
  payload_retention_mode: 'Payload Retention',
  fail_mode: 'Fail Mode',
  sample_rate: 'Sample Rate',
}

export function translateOption(
  t: TFunction,
  labels: Record<string, string>,
  value: string | undefined | null,
  fallback?: string
): string {
  if (!value) return fallback ?? ''
  const key = labels[value]
  return key ? t(key) : (fallback ?? value)
}

export function formatEffectiveFieldValue(
  t: TFunction,
  field: string,
  value: unknown
): string {
  if (typeof value === 'boolean') {
    return value ? t('Enabled') : t('Disabled')
  }
  const str = String(value ?? '')
  switch (field) {
    case 'capture_mode':
      return translateOption(t, CAPTURE_MODE_LABELS, str)
    case 'payload_retention_mode':
      return translateOption(t, PAYLOAD_RETENTION_LABELS, str)
    case 'fail_mode':
      return translateOption(t, FAIL_MODE_LABELS, str)
    default:
      return str
  }
}
