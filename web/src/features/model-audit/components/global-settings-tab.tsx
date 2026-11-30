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
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { BellRing, Database, Plus, Save, Send, Shield, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { LoadingState } from '@/components/loading-state'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { handleServerError } from '@/lib/handle-server-error'

import {
  createModelAuditPolicy,
  getModelAuditSettings,
  listModelAuditPolicies,
  MODEL_AUDIT_QUERY_KEYS,
  testModelAuditAlertOutbound,
  triggerModelAuditCleanup,
  updateModelAuditPolicy,
  updateModelAuditSettings,
} from '../api'
import {
  ALERT_WEBHOOK_TYPE_LABELS,
  CAPTURE_MODE_LABELS,
  FAIL_MODE_LABELS,
  GROUP_BINDING_MODE_LABELS,
  PAYLOAD_RETENTION_LABELS,
  RISK_LEVEL_LABELS,
  translateOption,
} from '../labels'
import type {
  AlertWebhookType,
  CaptureMode,
  FailMode,
  GroupBindingMode,
  ModelAuditPolicy,
  ModelAuditSettings,
  PayloadRetentionMode,
  RuleSeverity,
} from '../types'

interface GlobalSettingsTabProps {
  canWrite: boolean
  onGoToPolicies?: () => void
}

const DEFAULT_SETTINGS_FORM: ModelAuditSettings = {
  group_binding_mode: 'linked',
  encrypt_stored_data: true,
  auto_cleanup_enabled: true,
  event_retention_days: 90,
  artifact_ttl_days: 30,
  alert_webhook_enabled: false,
  alert_webhook_type: 'webhook',
  alert_webhook_url: '',
  alert_webhook_secret: '',
  alert_webhook_secret_configured: false,
  alert_min_severity: 'high',
  alert_email_enabled: false,
  alert_email_to: '',
  report_digest_enabled: false,
  report_digest_email: '',
  report_digest_hours: 24,
}

export function GlobalSettingsTab(props: GlobalSettingsTabProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const settingsQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.settings,
    queryFn: getModelAuditSettings,
  })
  const policiesQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.policies,
    queryFn: listModelAuditPolicies,
  })

  const [form, setForm] = useState<ModelAuditSettings>(DEFAULT_SETTINGS_FORM)
  const [cleanupConfirmOpen, setCleanupConfirmOpen] = useState(false)

  useEffect(() => {
    if (settingsQuery.data) {
      setForm({
        ...DEFAULT_SETTINGS_FORM,
        ...settingsQuery.data,
        alert_webhook_secret: '',
        clear_alert_webhook_secret: false,
      })
    }
  }, [settingsQuery.data])

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ['model-audit'] })
  }

  const savePolicyMutation = useMutation({
    mutationFn: (payload: Partial<ModelAuditPolicy>) =>
      payload.id
        ? updateModelAuditPolicy(payload.id, payload)
        : createModelAuditPolicy(payload),
    onSuccess: () => {
      toast.success(t('Global baseline policy updated'))
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  const saveSettingsMutation = useMutation({
    mutationFn: updateModelAuditSettings,
    onSuccess: (saved) => {
      setForm({
        ...DEFAULT_SETTINGS_FORM,
        ...saved,
        alert_webhook_secret: '',
        clear_alert_webhook_secret: false,
      })
      toast.success(t('Global audit settings saved'))
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  const testAlertMutation = useMutation({
    mutationFn: () =>
      testModelAuditAlertOutbound({
        alert_webhook_enabled: form.alert_webhook_enabled,
        alert_webhook_type: form.alert_webhook_type,
        alert_webhook_url: form.alert_webhook_url,
        alert_webhook_secret: form.alert_webhook_secret || undefined,
        alert_email_enabled: form.alert_email_enabled,
        alert_email_to: form.alert_email_to,
      }),
    onSuccess: (res) => {
      if (res.warnings && res.warnings.length > 0) {
        toast.warning(res.warnings.join('; '))
      } else {
        toast.success(t('Test alert dispatched successfully'))
      }
    },
    onError: (err) => handleServerError(err),
  })

  const cleanupMutation = useMutation({
    mutationFn: triggerModelAuditCleanup,
    onSuccess: (res) => {
      setCleanupConfirmOpen(false)
      toast.success(
        t('Cleanup completed: {{artifacts}} artifacts, {{events}} events removed', {
          artifacts: res.removed_artifacts,
          events: res.removed_events,
        })
      )
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  if (settingsQuery.isLoading || policiesQuery.isLoading) {
    return <LoadingState />
  }

  const policies = policiesQuery.data ?? []
  const globalPolicy =
    policies.find((p) => p.target_type === 'global' && p.enabled) ??
    policies.find((p) => p.target_type === 'global') ??
    null

  const updateGlobalField = (patch: Partial<ModelAuditPolicy>) => {
    if (!globalPolicy || !props.canWrite) return
    savePolicyMutation.mutate({
      ...globalPolicy,
      ...patch,
    })
  }

  return (
    <div className='space-y-6'>
      {/* 1. Global Policy Switches */}
      <Card>
        <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-4 space-y-0'>
          <div>
            <CardTitle className='flex items-center gap-2 text-base'>
              <Shield className='size-4' aria-hidden='true' />
              {t('Global Controls & Quick Switches')}
            </CardTitle>
            <CardDescription>
              {globalPolicy
                ? t(
                    'Baseline switches for active global policy "{{name}}". Higher tiers (group, role, user, token) override these defaults.',
                    { name: globalPolicy.name }
                  )
                : t(
                    'No global baseline policy configured yet. Initialize one to manage global bypass, audit-only, and detection switches.'
                  )}
            </CardDescription>
          </div>
          <div className='flex items-center gap-2'>
            {props.onGoToPolicies && (
              <Button
                size='sm'
                variant='outline'
                onClick={() => props.onGoToPolicies?.()}
              >
                {t('View Group & Tier Overrides')}
              </Button>
            )}
            {!globalPolicy && props.canWrite && (
              <Button
                size='sm'
                disabled={savePolicyMutation.isPending}
                onClick={() =>
                  savePolicyMutation.mutate({
                    name: 'Global Audit Baseline',
                    description: 'Default system-wide audit baseline policy',
                    enabled: true,
                    priority: 100,
                    target_type: 'global',
                    target_id: '',
                    bypass_all: false,
                    audit_only: false,
                    expires_at: 0,
                    scope_json: '',
                    sync_input_enabled: true,
                    pii_redact_enabled: true,
                    sync_output_enabled: true,
                    async_enabled: true,
                    behavior_enabled: true,
                    capture_mode: 'rule_matched',
                    capture_attachments: true,
                    attachment_max_mb: 20,
                    payload_retention_mode: 'sanitized',
                    fail_mode: 'fail_open',
                    sample_rate: 1,
                  })
                }
              >
                <Plus className='mr-1.5 size-4' aria-hidden='true' />
                {t('Initialize Global Policy')}
              </Button>
            )}
          </div>
        </CardHeader>
        {globalPolicy && (
          <CardContent className='space-y-4'>
            <div className='grid gap-3 sm:grid-cols-2 lg:grid-cols-3'>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <div>
                  <div className='font-medium'>{t('Policy Enabled')}</div>
                  <div className='text-muted-foreground'>
                    {t('Master switch for global baseline')}
                  </div>
                </div>
                <Switch
                  checked={!!globalPolicy.enabled}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) => updateGlobalField({ enabled: v })}
                />
              </label>
              <label className='flex items-center justify-between rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs'>
                <div>
                  <div className='font-medium'>
                    {t('Global Bypass (Bypass All)')}
                  </div>
                  <div className='text-muted-foreground'>
                    {t('Allow all traffic through without auditing')}
                  </div>
                </div>
                <Switch
                  checked={!!globalPolicy.bypass_all}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) => updateGlobalField({ bypass_all: v })}
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <div>
                  <div className='font-medium'>{t('Audit Only (Shadow)')}</div>
                  <div className='text-muted-foreground'>
                    {t('Record detections without blocking requests')}
                  </div>
                </div>
                <Switch
                  checked={!!globalPolicy.audit_only}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) => updateGlobalField({ audit_only: v })}
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <span>{t('Sync Input Guard')}</span>
                <Switch
                  checked={!!globalPolicy.sync_input_enabled}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) =>
                    updateGlobalField({ sync_input_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <span>{t('PII Redaction')}</span>
                <Switch
                  checked={!!globalPolicy.pii_redact_enabled}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) =>
                    updateGlobalField({ pii_redact_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <span>{t('Sync Output Guard')}</span>
                <Switch
                  checked={!!globalPolicy.sync_output_enabled}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) =>
                    updateGlobalField({ sync_output_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <span>{t('Async Deep Audit')}</span>
                <Switch
                  checked={!!globalPolicy.async_enabled}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) =>
                    updateGlobalField({ async_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <span>{t('Behavior Guard')}</span>
                <Switch
                  checked={!!globalPolicy.behavior_enabled}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) =>
                    updateGlobalField({ behavior_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
                <span>{t('Capture Attachments')}</span>
                <Switch
                  checked={!!globalPolicy.capture_attachments}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onCheckedChange={(v) =>
                    updateGlobalField({ capture_attachments: v })
                  }
                />
              </label>
            </div>

            <div className='grid gap-3 pt-1 sm:grid-cols-3'>
              <div className='space-y-1.5'>
                <Label>{t('Capture Mode')}</Label>
                <Select
                  value={globalPolicy.capture_mode || 'rule_matched'}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onValueChange={(v) =>
                    updateGlobalField({
                      capture_mode: (v as CaptureMode) ?? 'rule_matched',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        CAPTURE_MODE_LABELS,
                        globalPolicy.capture_mode || 'rule_matched'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='off'>
                      {translateOption(t, CAPTURE_MODE_LABELS, 'off')}
                    </SelectItem>
                    <SelectItem value='rule_matched'>
                      {translateOption(t, CAPTURE_MODE_LABELS, 'rule_matched')}
                    </SelectItem>
                    <SelectItem value='full_traffic'>
                      {translateOption(t, CAPTURE_MODE_LABELS, 'full_traffic')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Payload Retention')}</Label>
                <Select
                  value={globalPolicy.payload_retention_mode || 'sanitized'}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onValueChange={(v) =>
                    updateGlobalField({
                      payload_retention_mode:
                        (v as PayloadRetentionMode) ?? 'sanitized',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        PAYLOAD_RETENTION_LABELS,
                        globalPolicy.payload_retention_mode || 'sanitized'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='summary_only'>
                      {translateOption(
                        t,
                        PAYLOAD_RETENTION_LABELS,
                        'summary_only'
                      )}
                    </SelectItem>
                    <SelectItem value='sanitized'>
                      {translateOption(
                        t,
                        PAYLOAD_RETENTION_LABELS,
                        'sanitized'
                      )}
                    </SelectItem>
                    <SelectItem value='encrypted_raw'>
                      {translateOption(
                        t,
                        PAYLOAD_RETENTION_LABELS,
                        'encrypted_raw'
                      )}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Fail Mode')}</Label>
                <Select
                  value={globalPolicy.fail_mode || 'fail_open'}
                  disabled={!props.canWrite || savePolicyMutation.isPending}
                  onValueChange={(v) =>
                    updateGlobalField({
                      fail_mode: (v as FailMode) ?? 'fail_open',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        FAIL_MODE_LABELS,
                        globalPolicy.fail_mode || 'fail_open'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='fail_open'>
                      {translateOption(t, FAIL_MODE_LABELS, 'fail_open')}
                    </SelectItem>
                    <SelectItem value='fail_closed'>
                      {translateOption(t, FAIL_MODE_LABELS, 'fail_closed')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </CardContent>
        )}
      </Card>

      {/* 2. Storage, Encryption & Retention Cleanup */}
      <Card>
        <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-4 space-y-0'>
          <div>
            <CardTitle className='flex items-center gap-2 text-base'>
              <Database className='size-4' aria-hidden='true' />
              {t('Storage Encryption & Scheduled Cleanup')}
            </CardTitle>
            <CardDescription>
              {t(
                'Configure group binding semantics, AES-256-GCM encryption for stored payloads/attachments, and TTL retention windows.'
              )}
            </CardDescription>
          </div>
          {props.canWrite && (
            <Button
              size='sm'
              variant='outline'
              disabled={cleanupMutation.isPending}
              onClick={() => setCleanupConfirmOpen(true)}
            >
              <Trash2 className='mr-1.5 size-4' aria-hidden='true' />
              {t('Run Cleanup Now')}
            </Button>
          )}
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='grid gap-4 md:grid-cols-2'>
            <div className='space-y-1.5'>
              <Label>{t('Group Binding Mode')}</Label>
              <Select
                value={form.group_binding_mode}
                disabled={!props.canWrite}
                onValueChange={(val) =>
                  setForm({
                    ...form,
                    group_binding_mode: (val as GroupBindingMode) ?? 'linked',
                  })
                }
              >
                <SelectTrigger aria-label={t('Group Binding Mode')}>
                  <SelectValue>
                    {translateOption(
                      t,
                      GROUP_BINDING_MODE_LABELS,
                      form.group_binding_mode
                    )}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='linked'>
                    {t('Linked (Billing Group)')}
                  </SelectItem>
                  <SelectItem value='independent'>
                    {t('Independent (Audit Dept)')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>

            <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
              <div>
                <div className='font-medium'>
                  {t('Encrypt Stored Payloads & Attachments')}
                </div>
                <div className='text-muted-foreground'>
                  {t(
                    'Encrypts captured payloads and media blobs with AES-256-GCM at rest'
                  )}
                </div>
              </div>
              <Switch
                checked={form.encrypt_stored_data}
                disabled={!props.canWrite}
                onCheckedChange={(v) =>
                  setForm({ ...form, encrypt_stored_data: v })
                }
              />
            </label>

            <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
              <div>
                <div className='font-medium'>{t('Auto TTL Cleanup')}</div>
                <div className='text-muted-foreground'>
                  {t(
                    'Hourly background task removes expired blobs and audit events'
                  )}
                </div>
              </div>
              <Switch
                checked={form.auto_cleanup_enabled}
                disabled={!props.canWrite}
                onCheckedChange={(v) =>
                  setForm({ ...form, auto_cleanup_enabled: v })
                }
              />
            </label>

            <div className='grid grid-cols-2 gap-3'>
              <div className='space-y-1.5'>
                <Label>{t('Event Retention (Days)')}</Label>
                <Input
                  type='number'
                  min={1}
                  max={3650}
                  disabled={!props.canWrite}
                  value={form.event_retention_days}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      event_retention_days: Number(e.target.value) || 90,
                    })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Attachment TTL (Days)')}</Label>
                <Input
                  type='number'
                  min={1}
                  max={3650}
                  disabled={!props.canWrite}
                  value={form.artifact_ttl_days}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      artifact_ttl_days: Number(e.target.value) || 30,
                    })
                  }
                />
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 3. Outbound Alert Notification & Scheduled Report */}
      <Card>
        <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-4 space-y-0'>
          <div>
            <CardTitle className='flex items-center gap-2 text-base'>
              <BellRing className='size-4' aria-hidden='true' />
              {t('Alert Outbound & Scheduled Compliance Reports')}
            </CardTitle>
            <CardDescription>
              {t(
                'Push high-risk compliance alerts to Feishu, DingTalk, WeCom, Slack, Webhook, or SMTP Email, and schedule periodic HTML compliance digests.'
              )}
            </CardDescription>
          </div>
          {props.canWrite && (
            <Button
              size='sm'
              variant='outline'
              disabled={testAlertMutation.isPending}
              onClick={() => testAlertMutation.mutate()}
            >
              <Send className='mr-1.5 size-4' aria-hidden='true' />
              {t('Send Test Alert')}
            </Button>
          )}
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='grid gap-4 md:grid-cols-2'>
            <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
              <div>
                <div className='font-medium'>
                  {t('Enable Webhook / IM Alert Outbound')}
                </div>
                <div className='text-muted-foreground'>
                  {t('Deliver real-time notifications when alerts are raised')}
                </div>
              </div>
              <Switch
                checked={form.alert_webhook_enabled}
                disabled={!props.canWrite}
                onCheckedChange={(v) =>
                  setForm({ ...form, alert_webhook_enabled: v })
                }
              />
            </label>

            <div className='grid grid-cols-2 gap-3'>
              <div className='space-y-1.5'>
                <Label>{t('Alert Channel Type')}</Label>
                <Select
                  value={form.alert_webhook_type}
                  disabled={!props.canWrite}
                  onValueChange={(v) =>
                    setForm({
                      ...form,
                      alert_webhook_type: (v as AlertWebhookType) ?? 'webhook',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        ALERT_WEBHOOK_TYPE_LABELS,
                        form.alert_webhook_type
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='webhook'>
                      {translateOption(t, ALERT_WEBHOOK_TYPE_LABELS, 'webhook')}
                    </SelectItem>
                    <SelectItem value='feishu'>
                      {translateOption(t, ALERT_WEBHOOK_TYPE_LABELS, 'feishu')}
                    </SelectItem>
                    <SelectItem value='dingtalk'>
                      {translateOption(
                        t,
                        ALERT_WEBHOOK_TYPE_LABELS,
                        'dingtalk'
                      )}
                    </SelectItem>
                    <SelectItem value='wecom'>
                      {translateOption(t, ALERT_WEBHOOK_TYPE_LABELS, 'wecom')}
                    </SelectItem>
                    <SelectItem value='slack'>
                      {translateOption(t, ALERT_WEBHOOK_TYPE_LABELS, 'slack')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Minimum Alert Severity')}</Label>
                <Select
                  value={form.alert_min_severity}
                  disabled={!props.canWrite}
                  onValueChange={(v) =>
                    setForm({
                      ...form,
                      alert_min_severity: (v as RuleSeverity) ?? 'high',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        RISK_LEVEL_LABELS,
                        form.alert_min_severity
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='low'>
                      {translateOption(t, RISK_LEVEL_LABELS, 'low')}
                    </SelectItem>
                    <SelectItem value='medium'>
                      {translateOption(t, RISK_LEVEL_LABELS, 'medium')}
                    </SelectItem>
                    <SelectItem value='high'>
                      {translateOption(t, RISK_LEVEL_LABELS, 'high')}
                    </SelectItem>
                    <SelectItem value='critical'>
                      {translateOption(t, RISK_LEVEL_LABELS, 'critical')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className='space-y-1.5'>
              <Label>{t('Alert Webhook URL')}</Label>
              <Input
                disabled={!props.canWrite}
                value={form.alert_webhook_url}
                onChange={(e) =>
                  setForm({ ...form, alert_webhook_url: e.target.value })
                }
                placeholder='https://open.feishu.cn/open-apis/bot/v2/hook/...'
              />
            </div>

            <div className='space-y-1.5'>
              <div className='flex items-center justify-between'>
                <Label>{t('Webhook Signing Secret')}</Label>
                {form.alert_webhook_secret_configured && (
                  <div className='flex items-center gap-2'>
                    <Badge variant='secondary'>{t('Configured')}</Badge>
                    {props.canWrite && (
                      <Button
                        size='xs'
                        variant='ghost'
                        onClick={() =>
                          setForm({
                            ...form,
                            alert_webhook_secret: '',
                            alert_webhook_secret_configured: false,
                            clear_alert_webhook_secret: true,
                          })
                        }
                      >
                        {t('Clear')}
                      </Button>
                    )}
                  </div>
                )}
              </div>
              <Input
                type='password'
                disabled={!props.canWrite}
                value={form.alert_webhook_secret ?? ''}
                onChange={(e) =>
                  setForm({
                    ...form,
                    alert_webhook_secret: e.target.value,
                    clear_alert_webhook_secret: false,
                  })
                }
                placeholder={
                  form.alert_webhook_secret_configured
                    ? t('Leave blank to keep existing secret')
                    : t('Optional HMAC signing secret')
                }
              />
            </div>

            <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
              <div>
                <div className='font-medium'>{t('Enable Email Alerts')}</div>
                <div className='text-muted-foreground'>
                  {t('Send security alerts via configured SMTP server')}
                </div>
              </div>
              <Switch
                checked={form.alert_email_enabled}
                disabled={!props.canWrite}
                onCheckedChange={(v) =>
                  setForm({ ...form, alert_email_enabled: v })
                }
              />
            </label>

            <div className='space-y-1.5'>
              <Label>{t('Alert Email Recipients')}</Label>
              <Input
                disabled={!props.canWrite}
                value={form.alert_email_to}
                onChange={(e) =>
                  setForm({ ...form, alert_email_to: e.target.value })
                }
                placeholder='secops@example.com, audit@example.com'
              />
            </div>

            <label className='flex items-center justify-between rounded-md border p-3 text-xs'>
              <div>
                <div className='font-medium'>
                  {t('Enable Scheduled Compliance Digest')}
                </div>
                <div className='text-muted-foreground'>
                  {t('Periodically email HTML compliance summary reports')}
                </div>
              </div>
              <Switch
                checked={form.report_digest_enabled}
                disabled={!props.canWrite}
                onCheckedChange={(v) =>
                  setForm({ ...form, report_digest_enabled: v })
                }
              />
            </label>

            <div className='grid grid-cols-3 gap-3'>
              <div className='col-span-2 space-y-1.5'>
                <Label>{t('Digest Email Recipients')}</Label>
                <Input
                  disabled={!props.canWrite}
                  value={form.report_digest_email}
                  onChange={(e) =>
                    setForm({ ...form, report_digest_email: e.target.value })
                  }
                  placeholder='compliance@example.com'
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Interval (Hours)')}</Label>
                <Input
                  type='number'
                  min={1}
                  max={720}
                  disabled={!props.canWrite}
                  value={form.report_digest_hours}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      report_digest_hours: Number(e.target.value) || 24,
                    })
                  }
                />
              </div>
            </div>
          </div>

          {props.canWrite && (
            <div className='flex justify-end pt-2'>
              <Button
                disabled={saveSettingsMutation.isPending}
                onClick={() => saveSettingsMutation.mutate(form)}
              >
                <Save className='mr-1.5 size-4' aria-hidden='true' />
                {t('Save Operational Settings')}
              </Button>
            </div>
          )}
        </CardContent>
      </Card>

      <ConfirmDialog
        open={cleanupConfirmOpen}
        onOpenChange={setCleanupConfirmOpen}
        title={t('Run Expired Data Cleanup')}
        desc={t(
          'Delete expired attachment blobs and audit events older than {{days}} days immediately?',
          { days: form.event_retention_days }
        )}
        confirmText={t('Run Cleanup Now')}
        destructive
        isLoading={cleanupMutation.isPending}
        handleConfirm={() => cleanupMutation.mutate()}
      />
    </div>
  )
}
