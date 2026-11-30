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
import { api } from '@/lib/http-client'
import { requireServerSuccess } from '@/lib/server-error-message'

import type {
  AlertWebhookType,
  CleanupResult,
  CompliancePreset,
  DryRunResult,
  EffectivePolicy,
  GroupBindingMode,
  ModelAuditAlert,
  ModelAuditDataLookupItem,
  ModelAuditEvent,
  ModelAuditEventPayloadResponse,
  ModelAuditOverviewResponse,
  ModelAuditPolicy,
  ModelAuditRule,
  ModelAuditSettings,
  ModelAuditWordlist,
  TestAlertResult,
} from './types'

export const MODEL_AUDIT_QUERY_KEYS = {
  overview: (hours: number) => ['model-audit', 'overview', hours] as const,
  settings: ['model-audit', 'settings'] as const,
  policies: ['model-audit', 'policies'] as const,
  rules: (policyId?: number) => ['model-audit', 'rules', policyId ?? 0] as const,
  wordlists: ['model-audit', 'wordlists'] as const,
  presets: ['model-audit', 'presets'] as const,
  events: (params: Record<string, unknown>) =>
    ['model-audit', 'events', params] as const,
  dataLookup: (params: Record<string, unknown>) =>
    ['model-audit', 'data-lookup', params] as const,
  alerts: (params: Record<string, unknown>) =>
    ['model-audit', 'alerts', params] as const,
}

export async function getModelAuditOverview(
  hours = 24
): Promise<ModelAuditOverviewResponse> {
  const res = await api.get('/api/model-audit/overview', { params: { hours } })
  return requireServerSuccess(res.data).data as ModelAuditOverviewResponse
}

export async function getModelAuditSettings(): Promise<ModelAuditSettings> {
  const res = await api.get('/api/model-audit/settings')
  return requireServerSuccess(res.data).data as ModelAuditSettings
}

export async function updateModelAuditSettings(
  payload: Partial<ModelAuditSettings> | GroupBindingMode
): Promise<ModelAuditSettings> {
  const body =
    typeof payload === 'string' ? { group_binding_mode: payload } : payload
  const res = await api.put('/api/model-audit/settings', body)
  return requireServerSuccess(res.data).data as ModelAuditSettings
}

export async function testModelAuditAlertOutbound(payload: {
  alert_webhook_enabled?: boolean
  alert_webhook_type?: AlertWebhookType
  alert_webhook_url?: string
  alert_webhook_secret?: string
  alert_email_enabled?: boolean
  alert_email_to?: string
}): Promise<TestAlertResult> {
  const res = await api.post('/api/model-audit/settings/test-alert', payload)
  return requireServerSuccess(res.data).data as TestAlertResult
}

export async function triggerModelAuditCleanup(): Promise<CleanupResult> {
  const res = await api.post('/api/model-audit/maintenance/cleanup')
  return requireServerSuccess(res.data).data as CleanupResult
}

export async function listModelAuditPolicies(): Promise<ModelAuditPolicy[]> {
  const res = await api.get('/api/model-audit/policies')
  return (requireServerSuccess(res.data).data as ModelAuditPolicy[]) ?? []
}

export async function createModelAuditPolicy(
  payload: Partial<ModelAuditPolicy>
): Promise<ModelAuditPolicy> {
  const res = await api.post('/api/model-audit/policies', payload)
  return requireServerSuccess(res.data).data as ModelAuditPolicy
}

export async function updateModelAuditPolicy(
  id: number,
  payload: Partial<ModelAuditPolicy>
): Promise<ModelAuditPolicy> {
  const res = await api.put(`/api/model-audit/policies/${id}`, payload)
  return requireServerSuccess(res.data).data as ModelAuditPolicy
}

export async function deleteModelAuditPolicy(id: number): Promise<void> {
  const res = await api.delete(`/api/model-audit/policies/${id}`)
  requireServerSuccess(res.data)
}

export async function listModelAuditRules(
  policyId = 0
): Promise<ModelAuditRule[]> {
  const res = await api.get('/api/model-audit/rules', {
    params: policyId > 0 ? { policy_id: policyId } : undefined,
  })
  return (requireServerSuccess(res.data).data as ModelAuditRule[]) ?? []
}

export async function createModelAuditRule(
  payload: Partial<ModelAuditRule>
): Promise<ModelAuditRule> {
  const res = await api.post('/api/model-audit/rules', payload)
  return requireServerSuccess(res.data).data as ModelAuditRule
}

export async function updateModelAuditRule(
  id: number,
  payload: Partial<ModelAuditRule>
): Promise<ModelAuditRule> {
  const res = await api.put(`/api/model-audit/rules/${id}`, payload)
  return requireServerSuccess(res.data).data as ModelAuditRule
}

export async function deleteModelAuditRule(id: number): Promise<void> {
  const res = await api.delete(`/api/model-audit/rules/${id}`)
  requireServerSuccess(res.data)
}

export async function listModelAuditWordlists(): Promise<ModelAuditWordlist[]> {
  const res = await api.get('/api/model-audit/wordlists')
  return (requireServerSuccess(res.data).data as ModelAuditWordlist[]) ?? []
}

export async function createModelAuditWordlist(
  payload: Partial<ModelAuditWordlist>
): Promise<ModelAuditWordlist> {
  const res = await api.post('/api/model-audit/wordlists', payload)
  return requireServerSuccess(res.data).data as ModelAuditWordlist
}

export async function updateModelAuditWordlist(
  id: number,
  payload: Partial<ModelAuditWordlist>
): Promise<ModelAuditWordlist> {
  const res = await api.put(`/api/model-audit/wordlists/${id}`, payload)
  return requireServerSuccess(res.data).data as ModelAuditWordlist
}

export async function deleteModelAuditWordlist(id: number): Promise<void> {
  const res = await api.delete(`/api/model-audit/wordlists/${id}`)
  requireServerSuccess(res.data)
}

export async function getEffectiveModelAuditPolicy(params: {
  user_id?: number
  user_role?: number
  token_id?: number
  channel_id?: number
  billing_group?: string
  audit_department?: string
  model?: string
}): Promise<EffectivePolicy> {
  const res = await api.get('/api/model-audit/effective-policy', { params })
  return requireServerSuccess(res.data).data as EffectivePolicy
}

export async function dryRunModelAudit(input: {
  subject: {
    user_id?: number
    user_role?: number
    token_id?: number
    channel_id?: number
    billing_group?: string
    audit_department?: string
    model_name?: string
  }
  prompt: string
  response: string
}): Promise<DryRunResult> {
  const res = await api.post('/api/model-audit/dry-run', input)
  return requireServerSuccess(res.data).data as DryRunResult
}

export async function listModelAuditEvents(params: {
  p: number
  page_size: number
  user_id?: number
  token_id?: number
  model?: string
  sync_decision?: string
  risk_level?: string
}): Promise<{ items: ModelAuditEvent[]; total: number }> {
  const res = await api.get('/api/model-audit/events', { params })
  return requireServerSuccess(res.data).data as {
    items: ModelAuditEvent[]
    total: number
  }
}

export async function getModelAuditEventPayload(
  eventId: string
): Promise<ModelAuditEventPayloadResponse> {
  const res = await api.get(
    `/api/model-audit/events/${encodeURIComponent(eventId)}/payload`
  )
  return requireServerSuccess(res.data).data as ModelAuditEventPayloadResponse
}

export async function fetchModelAuditArtifactBlob(
  artifactId: string,
  download = false
): Promise<Blob> {
  const res = await api.get(
    `/api/model-audit/artifacts/${encodeURIComponent(artifactId)}`,
    {
      params: download ? { download: 1 } : undefined,
      responseType: 'blob',
    }
  )
  return res.data as Blob
}

export async function searchModelAuditDataLookup(params: {
  p: number
  page_size: number
  data_type?: string
  direction?: string
  keyword?: string
  user_id?: number
  audit_department?: string
  model?: string
  sync_decision?: string
}): Promise<{ items: ModelAuditDataLookupItem[]; total: number }> {
  const res = await api.get('/api/model-audit/data-lookup', { params })
  return requireServerSuccess(res.data).data as {
    items: ModelAuditDataLookupItem[]
    total: number
  }
}

export async function listModelAuditAlerts(params: {
  p: number
  page_size: number
  status?: string
}): Promise<{ items: ModelAuditAlert[]; total: number }> {
  const res = await api.get('/api/model-audit/alerts', { params })
  return requireServerSuccess(res.data).data as {
    items: ModelAuditAlert[]
    total: number
  }
}

export async function updateModelAuditAlert(
  id: number,
  payload: { status: ModelAuditAlert['status']; review_note?: string }
): Promise<void> {
  const res = await api.patch(`/api/model-audit/alerts/${id}`, payload)
  requireServerSuccess(res.data)
}

export async function listModelAuditPresets(): Promise<CompliancePreset[]> {
  const res = await api.get('/api/model-audit/presets')
  return (requireServerSuccess(res.data).data as CompliancePreset[]) ?? []
}

export async function applyModelAuditPreset(
  key: string
): Promise<ModelAuditPolicy> {
  const res = await api.post(
    `/api/model-audit/presets/${encodeURIComponent(key)}/apply`
  )
  return requireServerSuccess(res.data).data as ModelAuditPolicy
}

export async function exportModelAuditReport(
  hours = 168,
  format: 'html' | 'pdf' = 'html'
): Promise<Blob> {
  const res = await api.post(
    '/api/model-audit/reports/export',
    { hours, format },
    { responseType: 'blob' }
  )
  return res.data as Blob
}

export type AlertQuickAction =
  | 'freeze_token'
  | 'revoke_exemptions'
  | 'rate_limit'
  | 'whitelist_false_positive'

export async function actionModelAuditAlert(
  id: number,
  payload: { action: AlertQuickAction; note?: string }
): Promise<void> {
  const res = await api.post(`/api/model-audit/alerts/${id}/action`, payload)
  requireServerSuccess(res.data)
}

export async function exportModelAuditWordlists(): Promise<{
  blob: Blob
  checksum?: string
  signature?: string
}> {
  const res = await api.get('/api/model-audit/wordlists/export', {
    responseType: 'blob',
  })
  const headers = res.headers as Record<string, unknown> | undefined
  const checksum =
    typeof headers?.['x-model-audit-checksum'] === 'string'
      ? headers['x-model-audit-checksum']
      : undefined
  const signature =
    typeof headers?.['x-model-audit-signature'] === 'string'
      ? headers['x-model-audit-signature']
      : undefined
  return { blob: res.data as Blob, checksum, signature }
}

export async function importModelAuditWordlists(payload: {
  wordlists: Partial<ModelAuditWordlist>[]
  signature_sha256?: string
}): Promise<{ imported: number }> {
  const res = await api.post('/api/model-audit/wordlists/import', payload)
  return requireServerSuccess(res.data).data as { imported: number }
}
