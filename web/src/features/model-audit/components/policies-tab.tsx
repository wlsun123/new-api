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
import { Download, Pencil, Plus, Trash2, Upload } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Dialog } from '@/components/dialog'
import { EmptyState } from '@/components/empty-state'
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import dayjs from '@/lib/dayjs'
import { handleServerError } from '@/lib/handle-server-error'

import {
  createModelAuditPolicy,
  createModelAuditRule,
  createModelAuditWordlist,
  deleteModelAuditPolicy,
  deleteModelAuditRule,
  deleteModelAuditWordlist,
  exportModelAuditWordlists,
  importModelAuditWordlists,
  listModelAuditPolicies,
  listModelAuditRules,
  listModelAuditWordlists,
  MODEL_AUDIT_QUERY_KEYS,
  updateModelAuditPolicy,
  updateModelAuditRule,
  updateModelAuditWordlist,
} from '../api'
import {
  CAPTURE_MODE_LABELS,
  DETECTOR_TYPE_LABELS,
  FAIL_MODE_LABELS,
  PAYLOAD_RETENTION_LABELS,
  RISK_LEVEL_LABELS,
  RULE_ACTION_LABELS,
  RULE_CATEGORY_LABELS,
  RULE_STAGE_LABELS,
  TARGET_TIER_LABELS,
  translateOption,
  WORDLIST_MATCH_MODE_LABELS,
} from '../labels'
import type {
  CaptureMode,
  FailMode,
  ModelAuditPolicy,
  ModelAuditRule,
  ModelAuditWordlist,
  PayloadRetentionMode,
  PolicyTargetType,
  RuleAction,
  RuleCategory,
  RuleDetectorType,
  RuleSeverity,
  RuleStage,
} from '../types'

interface PoliciesTabProps {
  canWrite: boolean
}

const DEFAULT_POLICY_FORM: Partial<ModelAuditPolicy> = {
  name: '',
  description: '',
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
}

const DEFAULT_RULE_FORM: Partial<ModelAuditRule> = {
  policy_id: 0,
  name: '',
  enabled: true,
  priority: 100,
  stage: 'ingress',
  category: 'compliance',
  detector_type: 'keyword',
  wordlist_id: 0,
  config_json: '',
  action: 'block',
  severity: 'high',
}

const DEFAULT_WORDLIST_FORM: Partial<ModelAuditWordlist> = {
  name: '',
  category: 'compliance',
  match_mode: 'keyword',
  entries_text: '',
}

export function PoliciesTab(props: PoliciesTabProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const policiesQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.policies,
    queryFn: listModelAuditPolicies,
  })
  const rulesQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.rules(),
    queryFn: () => listModelAuditRules(0),
  })
  const wordlistsQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.wordlists,
    queryFn: listModelAuditWordlists,
  })

  const [tierFilter, setTierFilter] = useState<'all' | PolicyTargetType>('all')
  const [policyForm, setPolicyForm] =
    useState<Partial<ModelAuditPolicy> | null>(null)
  const [ruleForm, setRuleForm] = useState<Partial<ModelAuditRule> | null>(null)
  const [wordlistForm, setWordlistForm] =
    useState<Partial<ModelAuditWordlist> | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [importPayload, setImportPayload] = useState('')
  const [importSignature, setImportSignature] = useState('')
  const [deleteTarget, setDeleteTarget] = useState<{
    kind: 'policy' | 'rule' | 'wordlist'
    id: number
    name: string
  } | null>(null)

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ['model-audit'] })
  }

  const savePolicyMutation = useMutation({
    mutationFn: (form: Partial<ModelAuditPolicy>) =>
      form.id
        ? updateModelAuditPolicy(form.id, form)
        : createModelAuditPolicy(form),
    onSuccess: () => {
      toast.success(t('Policy saved'))
      setPolicyForm(null)
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  const saveRuleMutation = useMutation({
    mutationFn: (form: Partial<ModelAuditRule>) =>
      form.id
        ? updateModelAuditRule(form.id, form)
        : createModelAuditRule(form),
    onSuccess: () => {
      toast.success(t('Rule saved'))
      setRuleForm(null)
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  const saveWordlistMutation = useMutation({
    mutationFn: (form: Partial<ModelAuditWordlist>) =>
      form.id
        ? updateModelAuditWordlist(form.id, form)
        : createModelAuditWordlist(form),
    onSuccess: () => {
      toast.success(t('Wordlist saved'))
      setWordlistForm(null)
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  const exportWordlistsMutation = useMutation({
    mutationFn: exportModelAuditWordlists,
    onSuccess: ({ blob, signature, checksum }) => {
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'model-audit-wordlists.json'
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      const proof = signature || checksum
      toast.success(
        proof
          ? t('Wordlists exported (signature: {{signature}})', {
              signature: proof.slice(0, 12),
            })
          : t('Wordlists exported')
      )
    },
    onError: (err) => handleServerError(err),
  })

  const importWordlistsMutation = useMutation({
    mutationFn: () => {
      const parsed: unknown = JSON.parse(importPayload)
      const list = Array.isArray(parsed)
        ? (parsed as Partial<ModelAuditWordlist>[])
        : (((parsed as { wordlists?: Partial<ModelAuditWordlist>[] })
            .wordlists ?? []) as Partial<ModelAuditWordlist>[])
      return importModelAuditWordlists({
        wordlists: list,
        signature_sha256: importSignature.trim() || undefined,
      })
    },
    onSuccess: (res) => {
      toast.success(t('Imported {{count}} wordlists', { count: res.imported }))
      setImportOpen(false)
      setImportPayload('')
      setImportSignature('')
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  const deleteMutation = useMutation({
    mutationFn: async (target: {
      kind: 'policy' | 'rule' | 'wordlist'
      id: number
    }) => {
      if (target.kind === 'policy') return deleteModelAuditPolicy(target.id)
      if (target.kind === 'rule') return deleteModelAuditRule(target.id)
      return deleteModelAuditWordlist(target.id)
    },
    onSuccess: () => {
      toast.success(t('Deleted'))
      setDeleteTarget(null)
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

  if (
    policiesQuery.isLoading ||
    rulesQuery.isLoading ||
    wordlistsQuery.isLoading
  ) {
    return <LoadingState />
  }

  const policies = policiesQuery.data ?? []
  const rules = rulesQuery.data ?? []
  const wordlists = wordlistsQuery.data ?? []
  const filteredPolicies =
    tierFilter === 'all'
      ? policies
      : policies.filter((p) => p.target_type === tierFilter)
  const scopedOverridePolicies = policies.filter(
    (p) => p.target_type !== 'global'
  )

  const renderTriStateLabel = (val?: boolean | null) => {
    if (val === true) {
      return <Badge variant='default'>{t('Enabled')}</Badge>
    }
    if (val === false) {
      return <Badge variant='secondary'>{t('Disabled')}</Badge>
    }
    return (
      <span className='text-muted-foreground text-xs'>{t('Inherit')}</span>
    )
  }

  const tierFilterChoices: Array<{
    value: 'all' | PolicyTargetType
    label: string
  }> = [
    { value: 'all', label: t('All Tiers') },
    { value: 'global', label: translateOption(t, TARGET_TIER_LABELS, 'global') },
    { value: 'role', label: translateOption(t, TARGET_TIER_LABELS, 'role') },
    { value: 'group', label: translateOption(t, TARGET_TIER_LABELS, 'group') },
    { value: 'user', label: translateOption(t, TARGET_TIER_LABELS, 'user') },
    { value: 'token', label: translateOption(t, TARGET_TIER_LABELS, 'token') },
  ]

  return (
    <div className='space-y-6'>
      {/* Policies */}
      <Card>
        <CardHeader className='flex flex-row flex-wrap items-center justify-between gap-4 space-y-0'>
          <div>
            <CardTitle className='text-base'>
              {t('5-Tier Audit Policies')}
            </CardTitle>
            <CardDescription>
              {t('Precedence: token > user > group > role > global')}
            </CardDescription>
          </div>
          <div className='flex flex-wrap items-center gap-2'>
            {tierFilterChoices.map((choice) => (
              <Button
                key={choice.value}
                size='xs'
                variant={tierFilter === choice.value ? 'default' : 'outline'}
                onClick={() => setTierFilter(choice.value)}
              >
                {choice.label}
              </Button>
            ))}
            {props.canWrite && (
              <Button
                size='sm'
                onClick={() => setPolicyForm({ ...DEFAULT_POLICY_FORM })}
              >
                <Plus className='mr-1.5 size-4' aria-hidden='true' />
                {t('Add Policy')}
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {filteredPolicies.length === 0 ? (
            <EmptyState title={t('No policies configured')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('Name')}</TableHead>
                  <TableHead>{t('Tier / Target')}</TableHead>
                  <TableHead>{t('Controls')}</TableHead>
                  <TableHead>{t('Capture / Retention')}</TableHead>
                  <TableHead>{t('Status')}</TableHead>
                  {props.canWrite && (
                    <TableHead className='text-right'>{t('Actions')}</TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredPolicies.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell>
                      <div className='font-medium'>{p.name}</div>
                      {p.expires_at > 0 && (
                        <div className='text-muted-foreground text-xs'>
                          {t('Expires')}:{' '}
                          {dayjs.unix(p.expires_at).format('YYYY-MM-DD HH:mm')}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline'>
                        {translateOption(t, TARGET_TIER_LABELS, p.target_type)}
                        {p.target_id ? `:${p.target_id}` : ''}
                      </Badge>
                    </TableCell>
                    <TableCell className='text-xs'>
                      <div className='flex flex-wrap gap-1'>
                        {p.bypass_all && (
                          <Badge variant='secondary'>{t('Bypass All')}</Badge>
                        )}
                        {p.audit_only && (
                          <Badge variant='secondary'>{t('Audit Only')}</Badge>
                        )}
                        {p.sync_input_enabled && (
                          <Badge variant='outline'>
                            {t('Sync Input Guard')}
                          </Badge>
                        )}
                        {p.pii_redact_enabled && (
                          <Badge variant='outline'>{t('PII Redaction')}</Badge>
                        )}
                        {p.sync_output_enabled && (
                          <Badge variant='outline'>
                            {t('Sync Output Guard')}
                          </Badge>
                        )}
                        {p.async_enabled && (
                          <Badge variant='outline'>
                            {t('Async Deep Audit')}
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className='text-xs'>
                      {translateOption(
                        t,
                        CAPTURE_MODE_LABELS,
                        p.capture_mode || 'off'
                      )}{' '}
                      /{' '}
                      {translateOption(
                        t,
                        PAYLOAD_RETENTION_LABELS,
                        p.payload_retention_mode || 'summary_only'
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant={p.enabled ? 'default' : 'secondary'}>
                        {p.enabled ? t('Enabled') : t('Disabled')}
                      </Badge>
                    </TableCell>
                    {props.canWrite && (
                      <TableCell className='text-right'>
                        <div className='flex justify-end gap-1'>
                          <Button
                            size='icon-xs'
                            variant='ghost'
                            aria-label={t('Edit')}
                            onClick={() => setPolicyForm({ ...p })}
                          >
                            <Pencil className='size-3.5' />
                          </Button>
                          <Button
                            size='icon-xs'
                            variant='ghost'
                            aria-label={t('Delete')}
                            onClick={() =>
                              setDeleteTarget({
                                kind: 'policy',
                                id: p.id,
                                name: p.name,
                              })
                            }
                          >
                            <Trash2 className='text-destructive size-3.5' />
                          </Button>
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Group & Scoped Policy Differences */}
      {scopedOverridePolicies.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className='text-base'>
              {t('Group & Scoped Policy Differences')}
            </CardTitle>
            <CardDescription>
              {t(
                'Shows how group, role, user, and token policies override the global baseline (unset fields inherit from lower tiers).'
              )}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('Tier / Target')}</TableHead>
                  <TableHead>{t('Bypass / Shadow')}</TableHead>
                  <TableHead>{t('Sync Input Guard')}</TableHead>
                  <TableHead>{t('PII Redaction')}</TableHead>
                  <TableHead>{t('Sync Output Guard')}</TableHead>
                  <TableHead>{t('Async Deep Audit')}</TableHead>
                  <TableHead>{t('Behavior Guard')}</TableHead>
                  <TableHead>{t('Capture / Retention')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scopedOverridePolicies.map((p) => (
                  <TableRow key={`diff-${p.id}`}>
                    <TableCell>
                      <div className='font-medium'>{p.name}</div>
                      <Badge variant='outline' className='mt-1'>
                        {translateOption(t, TARGET_TIER_LABELS, p.target_type)}
                        {p.target_id ? `:${p.target_id}` : ''}
                      </Badge>
                    </TableCell>
                    <TableCell className='text-xs'>
                      <div className='flex flex-wrap gap-1'>
                        {p.bypass_all && (
                          <Badge variant='secondary'>{t('Bypass All')}</Badge>
                        )}
                        {p.audit_only && (
                          <Badge variant='secondary'>{t('Audit Only')}</Badge>
                        )}
                        {!p.bypass_all && !p.audit_only && (
                          <span className='text-muted-foreground'>-</span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      {renderTriStateLabel(p.sync_input_enabled)}
                    </TableCell>
                    <TableCell>
                      {renderTriStateLabel(p.pii_redact_enabled)}
                    </TableCell>
                    <TableCell>
                      {renderTriStateLabel(p.sync_output_enabled)}
                    </TableCell>
                    <TableCell>
                      {renderTriStateLabel(p.async_enabled)}
                    </TableCell>
                    <TableCell>
                      {renderTriStateLabel(p.behavior_enabled)}
                    </TableCell>
                    <TableCell className='text-xs'>
                      {p.capture_mode
                        ? translateOption(
                            t,
                            CAPTURE_MODE_LABELS,
                            p.capture_mode
                          )
                        : t('Inherit')}{' '}
                      /{' '}
                      {p.payload_retention_mode
                        ? translateOption(
                            t,
                            PAYLOAD_RETENTION_LABELS,
                            p.payload_retention_mode
                          )
                        : t('Inherit')}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Rules */}
      <Card>
        <CardHeader className='flex flex-row items-center justify-between space-y-0'>
          <CardTitle className='text-base'>{t('Detection Rules')}</CardTitle>
          {props.canWrite && (
            <Button
              size='sm'
              onClick={() =>
                setRuleForm({
                  ...DEFAULT_RULE_FORM,
                  policy_id: policies[0]?.id ?? 0,
                  wordlist_id: wordlists[0]?.id ?? 0,
                })
              }
            >
              <Plus className='mr-1.5 size-4' aria-hidden='true' />
              {t('Add Rule')}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {rules.length === 0 ? (
            <EmptyState title={t('No rules configured')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('Name')}</TableHead>
                  <TableHead>{t('Policy ID')}</TableHead>
                  <TableHead>{t('Stage / Detector')}</TableHead>
                  <TableHead>{t('Action / Severity')}</TableHead>
                  <TableHead>{t('Status')}</TableHead>
                  {props.canWrite && (
                    <TableHead className='text-right'>{t('Actions')}</TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell className='font-medium'>{r.name}</TableCell>
                    <TableCell>#{r.policy_id}</TableCell>
                    <TableCell className='text-xs'>
                      {translateOption(t, RULE_STAGE_LABELS, r.stage)} ·{' '}
                      {translateOption(
                        t,
                        DETECTOR_TYPE_LABELS,
                        r.detector_type
                      )}
                    </TableCell>
                    <TableCell className='text-xs'>
                      <Badge variant='outline'>
                        {translateOption(t, RULE_ACTION_LABELS, r.action)}
                      </Badge>{' '}
                      <Badge variant='secondary'>
                        {translateOption(t, RISK_LEVEL_LABELS, r.severity)}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={r.enabled ? 'default' : 'secondary'}>
                        {r.enabled ? t('Enabled') : t('Disabled')}
                      </Badge>
                    </TableCell>
                    {props.canWrite && (
                      <TableCell className='text-right'>
                        <div className='flex justify-end gap-1'>
                          <Button
                            size='icon-xs'
                            variant='ghost'
                            aria-label={t('Edit')}
                            onClick={() => setRuleForm({ ...r })}
                          >
                            <Pencil className='size-3.5' />
                          </Button>
                          <Button
                            size='icon-xs'
                            variant='ghost'
                            aria-label={t('Delete')}
                            onClick={() =>
                              setDeleteTarget({
                                kind: 'rule',
                                id: r.id,
                                name: r.name,
                              })
                            }
                          >
                            <Trash2 className='text-destructive size-3.5' />
                          </Button>
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Wordlists */}
      <Card>
        <CardHeader className='flex flex-row items-center justify-between space-y-0'>
          <CardTitle className='text-base'>{t('Wordlists')}</CardTitle>
          <div className='flex flex-wrap items-center gap-2'>
            <Button
              size='sm'
              variant='outline'
              onClick={() => exportWordlistsMutation.mutate()}
              disabled={exportWordlistsMutation.isPending}
            >
              <Download className='mr-1.5 size-4' aria-hidden='true' />
              {t('Export Wordlists')}
            </Button>
            {props.canWrite && (
              <>
                <Button
                  size='sm'
                  variant='outline'
                  onClick={() => setImportOpen(true)}
                >
                  <Upload className='mr-1.5 size-4' aria-hidden='true' />
                  {t('Import Wordlists')}
                </Button>
                <Button
                  size='sm'
                  onClick={() => setWordlistForm({ ...DEFAULT_WORDLIST_FORM })}
                >
                  <Plus className='mr-1.5 size-4' aria-hidden='true' />
                  {t('Add Wordlist')}
                </Button>
              </>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {wordlists.length === 0 ? (
            <EmptyState title={t('No wordlists configured')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('ID')}</TableHead>
                  <TableHead>{t('Name')}</TableHead>
                  <TableHead>{t('Category / Mode')}</TableHead>
                  <TableHead>{t('Version')}</TableHead>
                  {props.canWrite && (
                    <TableHead className='text-right'>{t('Actions')}</TableHead>
                  )}
                </TableRow>
              </TableHeader>
              <TableBody>
                {wordlists.map((w) => (
                  <TableRow key={w.id}>
                    <TableCell>#{w.id}</TableCell>
                    <TableCell className='font-medium'>{w.name}</TableCell>
                    <TableCell className='text-xs'>
                      {translateOption(t, RULE_CATEGORY_LABELS, w.category)} ·{' '}
                      {translateOption(
                        t,
                        WORDLIST_MATCH_MODE_LABELS,
                        w.match_mode
                      )}
                    </TableCell>
                    <TableCell>v{w.version}</TableCell>
                    {props.canWrite && (
                      <TableCell className='text-right'>
                        <div className='flex justify-end gap-1'>
                          <Button
                            size='icon-xs'
                            variant='ghost'
                            aria-label={t('Edit')}
                            onClick={() => setWordlistForm({ ...w })}
                          >
                            <Pencil className='size-3.5' />
                          </Button>
                          <Button
                            size='icon-xs'
                            variant='ghost'
                            aria-label={t('Delete')}
                            onClick={() =>
                              setDeleteTarget({
                                kind: 'wordlist',
                                id: w.id,
                                name: w.name,
                              })
                            }
                          >
                            <Trash2 className='text-destructive size-3.5' />
                          </Button>
                        </div>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Policy Dialog */}
      <Dialog
        open={!!policyForm}
        onOpenChange={(open) => {
          if (!open) setPolicyForm(null)
        }}
        title={policyForm?.id ? t('Edit Policy') : t('Create Policy')}
        footer={
          <>
            <Button variant='outline' onClick={() => setPolicyForm(null)}>
              {t('Cancel')}
            </Button>
            <Button
              disabled={savePolicyMutation.isPending}
              onClick={() => {
                if (policyForm) savePolicyMutation.mutate(policyForm)
              }}
            >
              {t('Save')}
            </Button>
          </>
        }
      >
        {policyForm && (
          <div className='space-y-4'>
            <div className='grid gap-3 sm:grid-cols-2'>
              <div className='space-y-1.5'>
                <Label>{t('Name')}</Label>
                <Input
                  value={policyForm.name ?? ''}
                  onChange={(e) =>
                    setPolicyForm({ ...policyForm, name: e.target.value })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Priority')}</Label>
                <Input
                  type='number'
                  value={policyForm.priority ?? 100}
                  onChange={(e) =>
                    setPolicyForm({
                      ...policyForm,
                      priority: Number(e.target.value) || 0,
                    })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Target Tier')}</Label>
                <Select
                  value={policyForm.target_type ?? 'global'}
                  onValueChange={(v) =>
                    setPolicyForm({
                      ...policyForm,
                      target_type: (v as PolicyTargetType) ?? 'global',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        TARGET_TIER_LABELS,
                        policyForm.target_type ?? 'global'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='global'>
                      {translateOption(t, TARGET_TIER_LABELS, 'global')}
                    </SelectItem>
                    <SelectItem value='role'>
                      {translateOption(t, TARGET_TIER_LABELS, 'role')}
                    </SelectItem>
                    <SelectItem value='group'>
                      {translateOption(t, TARGET_TIER_LABELS, 'group')}
                    </SelectItem>
                    <SelectItem value='user'>
                      {translateOption(t, TARGET_TIER_LABELS, 'user')}
                    </SelectItem>
                    <SelectItem value='token'>
                      {translateOption(t, TARGET_TIER_LABELS, 'token')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Target ID')}</Label>
                <Input
                  value={policyForm.target_id ?? ''}
                  onChange={(e) =>
                    setPolicyForm({ ...policyForm, target_id: e.target.value })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Capture Mode')}</Label>
                <Select
                  value={policyForm.capture_mode || 'rule_matched'}
                  onValueChange={(v) =>
                    setPolicyForm({
                      ...policyForm,
                      capture_mode: (v as CaptureMode) ?? 'rule_matched',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        CAPTURE_MODE_LABELS,
                        policyForm.capture_mode || 'rule_matched'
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
                  value={policyForm.payload_retention_mode || 'sanitized'}
                  onValueChange={(v) =>
                    setPolicyForm({
                      ...policyForm,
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
                        policyForm.payload_retention_mode || 'sanitized'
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
                  value={policyForm.fail_mode || 'fail_open'}
                  onValueChange={(v) =>
                    setPolicyForm({
                      ...policyForm,
                      fail_mode: (v as FailMode) ?? 'fail_open',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        FAIL_MODE_LABELS,
                        policyForm.fail_mode || 'fail_open'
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
              <div className='space-y-1.5'>
                <Label>{t('Expires At (Unix Timestamp)')}</Label>
                <Input
                  type='number'
                  value={policyForm.expires_at ?? 0}
                  onChange={(e) =>
                    setPolicyForm({
                      ...policyForm,
                      expires_at: Number(e.target.value) || 0,
                    })
                  }
                />
              </div>
            </div>

            <div className='space-y-1.5'>
              <Label>{t('Scope JSON')}</Label>
              <Input
                value={policyForm.scope_json ?? ''}
                onChange={(e) =>
                  setPolicyForm({ ...policyForm, scope_json: e.target.value })
                }
                placeholder='{"models":["gpt-4*"],"channel_ids":[1]}'
              />
            </div>

            <div className='grid gap-3 sm:grid-cols-2'>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Enabled')}</span>
                <Switch
                  checked={!!policyForm.enabled}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Bypass All')}</span>
                <Switch
                  checked={!!policyForm.bypass_all}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, bypass_all: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Audit Only')}</span>
                <Switch
                  checked={!!policyForm.audit_only}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, audit_only: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Sync Input Guard')}</span>
                <Switch
                  checked={!!policyForm.sync_input_enabled}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, sync_input_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('PII Redaction')}</span>
                <Switch
                  checked={!!policyForm.pii_redact_enabled}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, pii_redact_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Sync Output Guard')}</span>
                <Switch
                  checked={!!policyForm.sync_output_enabled}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, sync_output_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Async Deep Audit')}</span>
                <Switch
                  checked={!!policyForm.async_enabled}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, async_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Behavior Guard')}</span>
                <Switch
                  checked={!!policyForm.behavior_enabled}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, behavior_enabled: v })
                  }
                />
              </label>
              <label className='flex items-center justify-between rounded border p-2 text-xs'>
                <span>{t('Capture Attachments')}</span>
                <Switch
                  checked={!!policyForm.capture_attachments}
                  onCheckedChange={(v) =>
                    setPolicyForm({ ...policyForm, capture_attachments: v })
                  }
                />
              </label>
            </div>
          </div>
        )}
      </Dialog>

      {/* Rule Dialog */}
      <Dialog
        open={!!ruleForm}
        onOpenChange={(open) => {
          if (!open) setRuleForm(null)
        }}
        title={ruleForm?.id ? t('Edit Rule') : t('Create Rule')}
        footer={
          <>
            <Button variant='outline' onClick={() => setRuleForm(null)}>
              {t('Cancel')}
            </Button>
            <Button
              disabled={saveRuleMutation.isPending}
              onClick={() => {
                if (ruleForm) saveRuleMutation.mutate(ruleForm)
              }}
            >
              {t('Save')}
            </Button>
          </>
        }
      >
        {ruleForm && (
          <div className='space-y-4'>
            <div className='grid gap-3 sm:grid-cols-2'>
              <div className='space-y-1.5'>
                <Label>{t('Name')}</Label>
                <Input
                  value={ruleForm.name ?? ''}
                  onChange={(e) =>
                    setRuleForm({ ...ruleForm, name: e.target.value })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Policy ID')}</Label>
                <Input
                  type='number'
                  value={ruleForm.policy_id ?? 0}
                  onChange={(e) =>
                    setRuleForm({
                      ...ruleForm,
                      policy_id: Number(e.target.value) || 0,
                    })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Stage')}</Label>
                <Select
                  value={ruleForm.stage ?? 'ingress'}
                  onValueChange={(v) =>
                    setRuleForm({
                      ...ruleForm,
                      stage: (v as RuleStage) ?? 'ingress',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        RULE_STAGE_LABELS,
                        ruleForm.stage ?? 'ingress'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='ingress'>
                      {translateOption(t, RULE_STAGE_LABELS, 'ingress')}
                    </SelectItem>
                    <SelectItem value='reply'>
                      {translateOption(t, RULE_STAGE_LABELS, 'reply')}
                    </SelectItem>
                    <SelectItem value='async'>
                      {translateOption(t, RULE_STAGE_LABELS, 'async')}
                    </SelectItem>
                    <SelectItem value='behavior'>
                      {translateOption(t, RULE_STAGE_LABELS, 'behavior')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Category')}</Label>
                <Select
                  value={ruleForm.category ?? 'compliance'}
                  onValueChange={(v) =>
                    setRuleForm({
                      ...ruleForm,
                      category: (v as RuleCategory) ?? 'compliance',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        RULE_CATEGORY_LABELS,
                        ruleForm.category ?? 'compliance'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='compliance'>
                      {translateOption(t, RULE_CATEGORY_LABELS, 'compliance')}
                    </SelectItem>
                    <SelectItem value='pii'>
                      {translateOption(t, RULE_CATEGORY_LABELS, 'pii')}
                    </SelectItem>
                    <SelectItem value='injection'>
                      {translateOption(t, RULE_CATEGORY_LABELS, 'injection')}
                    </SelectItem>
                    <SelectItem value='permission'>
                      {translateOption(t, RULE_CATEGORY_LABELS, 'permission')}
                    </SelectItem>
                    <SelectItem value='anomaly'>
                      {translateOption(t, RULE_CATEGORY_LABELS, 'anomaly')}
                    </SelectItem>
                    <SelectItem value='whitelist'>
                      {translateOption(t, RULE_CATEGORY_LABELS, 'whitelist')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Detector Type')}</Label>
                <Select
                  value={ruleForm.detector_type ?? 'keyword'}
                  onValueChange={(v) =>
                    setRuleForm({
                      ...ruleForm,
                      detector_type: (v as RuleDetectorType) ?? 'keyword',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        DETECTOR_TYPE_LABELS,
                        ruleForm.detector_type ?? 'keyword'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='keyword'>
                      {translateOption(t, DETECTOR_TYPE_LABELS, 'keyword')}
                    </SelectItem>
                    <SelectItem value='regex'>
                      {translateOption(t, DETECTOR_TYPE_LABELS, 'regex')}
                    </SelectItem>
                    <SelectItem value='pii'>
                      {translateOption(t, DETECTOR_TYPE_LABELS, 'pii')}
                    </SelectItem>
                    <SelectItem value='openai_mod'>
                      {translateOption(t, DETECTOR_TYPE_LABELS, 'openai_mod')}
                    </SelectItem>
                    <SelectItem value='webhook_mod'>
                      {translateOption(t, DETECTOR_TYPE_LABELS, 'webhook_mod')}
                    </SelectItem>
                    <SelectItem value='redis_window'>
                      {translateOption(t, DETECTOR_TYPE_LABELS, 'redis_window')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Wordlist ID')}</Label>
                <Input
                  type='number'
                  value={ruleForm.wordlist_id ?? 0}
                  onChange={(e) =>
                    setRuleForm({
                      ...ruleForm,
                      wordlist_id: Number(e.target.value) || 0,
                    })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Action')}</Label>
                <Select
                  value={ruleForm.action ?? 'block'}
                  onValueChange={(v) =>
                    setRuleForm({
                      ...ruleForm,
                      action: (v as RuleAction) ?? 'block',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        RULE_ACTION_LABELS,
                        ruleForm.action ?? 'block'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='shadow'>
                      {translateOption(t, RULE_ACTION_LABELS, 'shadow')}
                    </SelectItem>
                    <SelectItem value='log'>
                      {translateOption(t, RULE_ACTION_LABELS, 'log')}
                    </SelectItem>
                    <SelectItem value='redact'>
                      {translateOption(t, RULE_ACTION_LABELS, 'redact')}
                    </SelectItem>
                    <SelectItem value='block'>
                      {translateOption(t, RULE_ACTION_LABELS, 'block')}
                    </SelectItem>
                    <SelectItem value='alert'>
                      {translateOption(t, RULE_ACTION_LABELS, 'alert')}
                    </SelectItem>
                    <SelectItem value='disable_token'>
                      {translateOption(t, RULE_ACTION_LABELS, 'disable_token')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Severity')}</Label>
                <Select
                  value={ruleForm.severity ?? 'high'}
                  onValueChange={(v) =>
                    setRuleForm({
                      ...ruleForm,
                      severity: (v as RuleSeverity) ?? 'high',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        RISK_LEVEL_LABELS,
                        ruleForm.severity ?? 'high'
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
              <div className='flex flex-wrap items-center justify-between gap-2'>
                <Label>{t('Config JSON')}</Label>
                <div className='flex flex-wrap gap-1'>
                  <Button
                    type='button'
                    size='xs'
                    variant='outline'
                    onClick={() =>
                      setRuleForm({
                        ...ruleForm,
                        stage: 'behavior',
                        category: 'permission',
                        detector_type: 'redis_window',
                        config_json: JSON.stringify(
                          {
                            allowed_models: ['gpt-4*'],
                            allowed_channels: [1, 2],
                            forbidden_tools: ['shell_exec'],
                            max_tokens_limit: 8192,
                          },
                          null,
                          2
                        ),
                      })
                    }
                  >
                    {t('Permission')}
                  </Button>
                  <Button
                    type='button'
                    size='xs'
                    variant='outline'
                    onClick={() =>
                      setRuleForm({
                        ...ruleForm,
                        stage: 'behavior',
                        category: 'anomaly',
                        detector_type: 'redis_window',
                        config_json: JSON.stringify(
                          {
                            window_seconds: 300,
                            max_requests: 60,
                            max_unique_ips: 3,
                            max_tokens_in_window: 200000,
                            max_quota_in_window: 50000,
                          },
                          null,
                          2
                        ),
                      })
                    }
                  >
                    {t('Redis Window')}
                  </Button>
                  <Button
                    type='button'
                    size='xs'
                    variant='outline'
                    onClick={() =>
                      setRuleForm({
                        ...ruleForm,
                        stage: 'async',
                        detector_type: 'openai_mod',
                        config_json: JSON.stringify(
                          {
                            endpoint: 'https://guard.internal/v1/chat/completions',
                            model: 'Qwen-Guard-7B',
                            timeout_ms: 2000,
                            allow_private_ip: true,
                          },
                          null,
                          2
                        ),
                      })
                    }
                  >
                    {t('OpenAI Moderation')}
                  </Button>
                  <Button
                    type='button'
                    size='xs'
                    variant='outline'
                    onClick={() =>
                      setRuleForm({
                        ...ruleForm,
                        stage: 'ingress',
                        detector_type: 'webhook_mod',
                        config_json: JSON.stringify(
                          {
                            endpoint: 'https://guard.internal/moderate',
                            timeout_ms: 150,
                            allow_private_ip: true,
                          },
                          null,
                          2
                        ),
                      })
                    }
                  >
                    {t('Webhook Moderation')}
                  </Button>
                </div>
              </div>
              <Textarea
                rows={4}
                value={ruleForm.config_json ?? ''}
                onChange={(e) =>
                  setRuleForm({ ...ruleForm, config_json: e.target.value })
                }
                placeholder='{"max_tokens_limit":8192,"allowed_channels":[1],"forbidden_tools":["shell_exec"]}'
              />
            </div>
            <label className='flex items-center justify-between rounded border p-2 text-xs'>
              <span>{t('Enabled')}</span>
              <Switch
                checked={!!ruleForm.enabled}
                onCheckedChange={(v) =>
                  setRuleForm({ ...ruleForm, enabled: v })
                }
              />
            </label>
          </div>
        )}
      </Dialog>

      {/* Wordlist Dialog */}
      <Dialog
        open={!!wordlistForm}
        onOpenChange={(open) => {
          if (!open) setWordlistForm(null)
        }}
        title={wordlistForm?.id ? t('Edit Wordlist') : t('Create Wordlist')}
        footer={
          <>
            <Button variant='outline' onClick={() => setWordlistForm(null)}>
              {t('Cancel')}
            </Button>
            <Button
              disabled={saveWordlistMutation.isPending}
              onClick={() => {
                if (wordlistForm) saveWordlistMutation.mutate(wordlistForm)
              }}
            >
              {t('Save')}
            </Button>
          </>
        }
      >
        {wordlistForm && (
          <div className='space-y-4'>
            <div className='grid gap-3 sm:grid-cols-3'>
              <div className='space-y-1.5'>
                <Label>{t('Name')}</Label>
                <Input
                  value={wordlistForm.name ?? ''}
                  onChange={(e) =>
                    setWordlistForm({ ...wordlistForm, name: e.target.value })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Category')}</Label>
                <Input
                  value={wordlistForm.category ?? 'compliance'}
                  onChange={(e) =>
                    setWordlistForm({
                      ...wordlistForm,
                      category: e.target.value,
                    })
                  }
                />
              </div>
              <div className='space-y-1.5'>
                <Label>{t('Match Mode')}</Label>
                <Select
                  value={wordlistForm.match_mode ?? 'keyword'}
                  onValueChange={(v) =>
                    setWordlistForm({
                      ...wordlistForm,
                      match_mode:
                        (v as ModelAuditWordlist['match_mode']) ?? 'keyword',
                    })
                  }
                >
                  <SelectTrigger>
                    <SelectValue>
                      {translateOption(
                        t,
                        WORDLIST_MATCH_MODE_LABELS,
                        wordlistForm.match_mode ?? 'keyword'
                      )}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='keyword'>
                      {translateOption(
                        t,
                        WORDLIST_MATCH_MODE_LABELS,
                        'keyword'
                      )}
                    </SelectItem>
                    <SelectItem value='exact'>
                      {translateOption(t, WORDLIST_MATCH_MODE_LABELS, 'exact')}
                    </SelectItem>
                    <SelectItem value='regex'>
                      {translateOption(t, WORDLIST_MATCH_MODE_LABELS, 'regex')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className='space-y-1.5'>
              <Label>{t('Entries (One per line)')}</Label>
              <Textarea
                rows={6}
                value={wordlistForm.entries_text ?? ''}
                onChange={(e) =>
                  setWordlistForm({
                    ...wordlistForm,
                    entries_text: e.target.value,
                  })
                }
              />
            </div>
          </div>
        )}
      </Dialog>

      <Dialog
        open={importOpen}
        onOpenChange={(open) => {
          if (!open) setImportOpen(false)
        }}
        title={t('Import Offline Wordlist Pack')}
        footer={
          <>
            <Button variant='outline' onClick={() => setImportOpen(false)}>
              {t('Cancel')}
            </Button>
            <Button
              disabled={
                importWordlistsMutation.isPending || !importPayload.trim()
              }
              onClick={() => importWordlistsMutation.mutate()}
            >
              {t('Import')}
            </Button>
          </>
        }
      >
        <div className='space-y-4'>
          <div className='space-y-1.5'>
            <Label>{t('Wordlists JSON')}</Label>
            <Textarea
              rows={8}
              value={importPayload}
              onChange={(e) => setImportPayload(e.target.value)}
              placeholder='[{"name":"custom.terms","category":"compliance","match_mode":"keyword","entries_text":"term1\nterm2"}]'
            />
          </div>
          <div className='space-y-1.5'>
            <Label>{t('Package Signature (Optional)')}</Label>
            <Input
              value={importSignature}
              onChange={(e) => setImportSignature(e.target.value)}
              placeholder={t(
                'Paste the X-Model-Audit-Signature header from the export'
              )}
            />
          </div>
        </div>
      </Dialog>

      <ConfirmDialog
        open={!!deleteTarget}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        destructive
        title={t('Confirm Deletion')}
        desc={t('Delete {{name}}? This action cannot be undone.', {
          name: deleteTarget?.name ?? '',
        })}
        isLoading={deleteMutation.isPending}
        handleConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget)
        }}
      />
    </div>
  )
}
