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
import { Pencil, Plus, Trash2 } from 'lucide-react'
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
  getModelAuditSettings,
  listModelAuditPolicies,
  listModelAuditRules,
  listModelAuditWordlists,
  MODEL_AUDIT_QUERY_KEYS,
  updateModelAuditPolicy,
  updateModelAuditRule,
  updateModelAuditSettings,
  updateModelAuditWordlist,
} from '../api'
import type {
  CaptureMode,
  FailMode,
  GroupBindingMode,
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

  const settingsQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.settings,
    queryFn: getModelAuditSettings,
  })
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

  const [policyForm, setPolicyForm] = useState<Partial<ModelAuditPolicy> | null>(
    null
  )
  const [ruleForm, setRuleForm] = useState<Partial<ModelAuditRule> | null>(null)
  const [wordlistForm, setWordlistForm] =
    useState<Partial<ModelAuditWordlist> | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<{
    kind: 'policy' | 'rule' | 'wordlist'
    id: number
    name: string
  } | null>(null)

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: ['model-audit'] })
  }

  const settingsMutation = useMutation({
    mutationFn: updateModelAuditSettings,
    onSuccess: () => {
      toast.success(t('Group binding mode updated'))
      invalidateAll()
    },
    onError: (err) => handleServerError(err),
  })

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
      form.id ? updateModelAuditRule(form.id, form) : createModelAuditRule(form),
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

  if (policiesQuery.isLoading || rulesQuery.isLoading || wordlistsQuery.isLoading) {
    return <LoadingState />
  }

  const policies = policiesQuery.data ?? []
  const rules = rulesQuery.data ?? []
  const wordlists = wordlistsQuery.data ?? []
  const bindingMode = settingsQuery.data?.group_binding_mode ?? 'linked'

  return (
    <div className='space-y-6'>
      {/* Group Binding Mode */}
      <Card>
        <CardHeader className='flex flex-row items-center justify-between gap-4 space-y-0'>
          <div>
            <CardTitle className='text-base'>
              {t('Group Binding Mode')}
            </CardTitle>
            <CardDescription>
              {t(
                'Choose whether group-tier policies bind to billing Group (linked) or independent User.AuditDepartment.'
              )}
            </CardDescription>
          </div>
          <Select
            value={bindingMode}
            disabled={!props.canWrite || settingsMutation.isPending}
            onValueChange={(val) =>
              settingsMutation.mutate((val as GroupBindingMode) ?? 'linked')
            }
          >
            <SelectTrigger className='w-52' aria-label={t('Group Binding Mode')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='linked'>{t('Linked (Billing Group)')}</SelectItem>
              <SelectItem value='independent'>
                {t('Independent (Audit Dept)')}
              </SelectItem>
            </SelectContent>
          </Select>
        </CardHeader>
      </Card>

      {/* Policies */}
      <Card>
        <CardHeader className='flex flex-row items-center justify-between space-y-0'>
          <div>
            <CardTitle className='text-base'>
              {t('5-Tier Audit Policies')}
            </CardTitle>
            <CardDescription>
              {t('Precedence: token > user > group > role > global')}
            </CardDescription>
          </div>
          {props.canWrite && (
            <Button
              size='sm'
              onClick={() => setPolicyForm({ ...DEFAULT_POLICY_FORM })}
            >
              <Plus className='mr-1.5 size-4' aria-hidden='true' />
              {t('Add Policy')}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {policies.length === 0 ? (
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
                {policies.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell>
                      <div className='font-medium'>{p.name}</div>
                      {p.expires_at > 0 && (
                        <div className='text-xs text-muted-foreground'>
                          {t('Expires')}:{' '}
                          {dayjs.unix(p.expires_at).format('YYYY-MM-DD HH:mm')}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline'>
                        {p.target_type}
                        {p.target_id ? `:${p.target_id}` : ''}
                      </Badge>
                    </TableCell>
                    <TableCell className='text-xs'>
                      <div className='flex flex-wrap gap-1'>
                        {p.bypass_all && (
                          <Badge variant='secondary'>bypass_all</Badge>
                        )}
                        {p.audit_only && (
                          <Badge variant='secondary'>audit_only</Badge>
                        )}
                        {p.sync_input_enabled && (
                          <Badge variant='outline'>sync_in</Badge>
                        )}
                        {p.pii_redact_enabled && (
                          <Badge variant='outline'>pii</Badge>
                        )}
                        {p.sync_output_enabled && (
                          <Badge variant='outline'>sync_out</Badge>
                        )}
                        {p.async_enabled && (
                          <Badge variant='outline'>async</Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className='text-xs'>
                      {p.capture_mode || 'off'} /{' '}
                      {p.payload_retention_mode || 'summary_only'}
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
                            <Trash2 className='size-3.5 text-destructive' />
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
                      {r.stage} · {r.detector_type}
                    </TableCell>
                    <TableCell className='text-xs'>
                      <Badge variant='outline'>{r.action}</Badge>{' '}
                      <Badge variant='secondary'>{r.severity}</Badge>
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
                            <Trash2 className='size-3.5 text-destructive' />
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
          {props.canWrite && (
            <Button
              size='sm'
              onClick={() => setWordlistForm({ ...DEFAULT_WORDLIST_FORM })}
            >
              <Plus className='mr-1.5 size-4' aria-hidden='true' />
              {t('Add Wordlist')}
            </Button>
          )}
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
                      {w.category} · {w.match_mode}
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
                            <Trash2 className='size-3.5 text-destructive' />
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='global'>global</SelectItem>
                    <SelectItem value='role'>role</SelectItem>
                    <SelectItem value='group'>group</SelectItem>
                    <SelectItem value='user'>user</SelectItem>
                    <SelectItem value='token'>token</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='off'>off</SelectItem>
                    <SelectItem value='rule_matched'>rule_matched</SelectItem>
                    <SelectItem value='full_traffic'>full_traffic</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='summary_only'>summary_only</SelectItem>
                    <SelectItem value='sanitized'>sanitized</SelectItem>
                    <SelectItem value='encrypted_raw'>encrypted_raw</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='fail_open'>fail_open</SelectItem>
                    <SelectItem value='fail_closed'>fail_closed</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='ingress'>ingress</SelectItem>
                    <SelectItem value='reply'>reply</SelectItem>
                    <SelectItem value='async'>async</SelectItem>
                    <SelectItem value='behavior'>behavior</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='compliance'>compliance</SelectItem>
                    <SelectItem value='pii'>pii</SelectItem>
                    <SelectItem value='injection'>injection</SelectItem>
                    <SelectItem value='permission'>permission</SelectItem>
                    <SelectItem value='anomaly'>anomaly</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='keyword'>keyword</SelectItem>
                    <SelectItem value='regex'>regex</SelectItem>
                    <SelectItem value='pii'>pii</SelectItem>
                    <SelectItem value='openai_mod'>openai_mod</SelectItem>
                    <SelectItem value='webhook_mod'>webhook_mod</SelectItem>
                    <SelectItem value='redis_window'>redis_window</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='shadow'>shadow</SelectItem>
                    <SelectItem value='log'>log</SelectItem>
                    <SelectItem value='redact'>redact</SelectItem>
                    <SelectItem value='block'>block</SelectItem>
                    <SelectItem value='alert'>alert</SelectItem>
                    <SelectItem value='disable_token'>disable_token</SelectItem>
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='low'>low</SelectItem>
                    <SelectItem value='medium'>medium</SelectItem>
                    <SelectItem value='high'>high</SelectItem>
                    <SelectItem value='critical'>critical</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className='space-y-1.5'>
              <Label>{t('Config JSON')}</Label>
              <Textarea
                rows={3}
                value={ruleForm.config_json ?? ''}
                onChange={(e) =>
                  setRuleForm({ ...ruleForm, config_json: e.target.value })
                }
                placeholder='{"max_tokens_limit":8192}'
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
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value='keyword'>keyword</SelectItem>
                    <SelectItem value='exact'>exact</SelectItem>
                    <SelectItem value='regex'>regex</SelectItem>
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
