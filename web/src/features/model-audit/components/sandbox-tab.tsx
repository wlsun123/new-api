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
import { useMutation } from '@tanstack/react-query'
import { Play, Search } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { CopyButton } from '@/components/copy-button'
import { StatusBadge, type StatusVariant } from '@/components/status-badge'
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
import { Textarea } from '@/components/ui/textarea'
import { handleServerError } from '@/lib/handle-server-error'

import { dryRunModelAudit, getEffectiveModelAuditPolicy } from '../api'
import {
  DECISION_LABELS,
  formatEffectiveFieldValue,
  GROUP_BINDING_MODE_LABELS,
  POLICY_FIELD_LABELS,
  RULE_ACTION_LABELS,
  RULE_STAGE_LABELS,
  TARGET_TIER_LABELS,
  translateOption,
} from '../labels'
import type { DryRunResult, EffectivePolicy } from '../types'

interface SandboxTabProps {
  canWrite: boolean
}

function dryRunDecisionVariant(decision: string): StatusVariant {
  if (decision === 'block' || decision === 'truncate') return 'danger'
  if (decision === 'redact') return 'warning'
  return 'success'
}

export function SandboxTab(props: SandboxTabProps) {
  const { t } = useTranslation()
  const [userId, setUserId] = useState('1')
  const [tokenId, setTokenId] = useState('')
  const [billingGroup, setBillingGroup] = useState('')
  const [auditDepartment, setAuditDepartment] = useState('')
  const [modelName, setModelName] = useState('gpt-4o')
  const [prompt, setPrompt] = useState('')
  const [response, setResponse] = useState('')
  const [effective, setEffective] = useState<EffectivePolicy | null>(null)
  const [dryRunResult, setDryRunResult] = useState<DryRunResult | null>(null)

  const inspectMutation = useMutation({
    mutationFn: () =>
      getEffectiveModelAuditPolicy({
        user_id: Number(userId) || undefined,
        token_id: Number(tokenId) || undefined,
        billing_group: billingGroup.trim() || undefined,
        audit_department: auditDepartment.trim() || undefined,
        model: modelName.trim() || undefined,
      }),
    onSuccess: (data) => setEffective(data),
    onError: (err) => handleServerError(err),
  })

  const dryRunMutation = useMutation({
    mutationFn: () =>
      dryRunModelAudit({
        subject: {
          user_id: Number(userId) || undefined,
          token_id: Number(tokenId) || undefined,
          billing_group: billingGroup.trim() || undefined,
          audit_department: auditDepartment.trim() || undefined,
          model_name: modelName.trim() || undefined,
        },
        prompt,
        response,
      }),
    onSuccess: (data) => {
      setDryRunResult(data)
      setEffective(data.effective)
    },
    onError: (err) => handleServerError(err),
  })

  return (
    <div className='grid gap-6 lg:grid-cols-2'>
      {/* Subject & Dry-Run Input */}
      <Card>
        <CardHeader>
          <CardTitle className='text-base'>
            {t('Effective Policy Inspector & Sandbox')}
          </CardTitle>
          <CardDescription>
            {t(
              'Inspect 5-tier merged policies and simulate PII redaction or rule matches before enabling in production.'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          <div className='grid gap-3 sm:grid-cols-2'>
            <div className='space-y-1.5'>
              <Label>{t('User ID')}</Label>
              <Input
                value={userId}
                onChange={(e) => setUserId(e.target.value)}
                placeholder='1'
              />
            </div>
            <div className='space-y-1.5'>
              <Label>{t('Token ID')}</Label>
              <Input
                value={tokenId}
                onChange={(e) => setTokenId(e.target.value)}
                placeholder={t('Optional')}
              />
            </div>
            <div className='space-y-1.5'>
              <Label>{t('Billing Group')}</Label>
              <Input
                value={billingGroup}
                onChange={(e) => setBillingGroup(e.target.value)}
                placeholder='default'
              />
            </div>
            <div className='space-y-1.5'>
              <Label>{t('Audit Department')}</Label>
              <Input
                value={auditDepartment}
                onChange={(e) => setAuditDepartment(e.target.value)}
                placeholder={t('Optional')}
              />
            </div>
          </div>

          <div className='space-y-1.5'>
            <Label>{t('Model')}</Label>
            <Input
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
              placeholder='gpt-4o'
            />
          </div>

          <div className='space-y-1.5'>
            <Label>{t('Sample Prompt')}</Label>
            <Textarea
              rows={3}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder={t('Enter sample prompt to simulate...')}
            />
          </div>

          <div className='space-y-1.5'>
            <Label>{t('Sample Response')}</Label>
            <Textarea
              rows={3}
              value={response}
              onChange={(e) => setResponse(e.target.value)}
              placeholder={t('Enter sample assistant output to simulate...')}
            />
          </div>

          <div className='flex flex-wrap gap-2'>
            <Button
              variant='outline'
              onClick={() => inspectMutation.mutate()}
              disabled={inspectMutation.isPending}
            >
              <Search className='mr-1.5 size-4' aria-hidden='true' />
              {t('Inspect Effective Policy')}
            </Button>
            {props.canWrite && (
              <Button
                onClick={() => dryRunMutation.mutate()}
                disabled={dryRunMutation.isPending}
              >
                <Play className='mr-1.5 size-4' aria-hidden='true' />
                {t('Run Dry-Run')}
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Results */}
      <div className='space-y-4'>
        {dryRunResult && (
          <Card>
            <CardHeader>
              <CardTitle className='flex items-center justify-between text-base'>
                <span>{t('Dry-Run Result')}</span>
                <StatusBadge
                  variant={dryRunDecisionVariant(dryRunResult.decision)}
                  label={`${translateOption(t, DECISION_LABELS, dryRunResult.decision)} (${dryRunResult.latency_ms} ms)`}
                />
              </CardTitle>
            </CardHeader>
            <CardContent className='space-y-3'>
              <div className='space-y-1'>
                <div className='flex items-center justify-between text-xs font-medium'>
                  <span>{t('Sanitized Prompt')}</span>
                  <CopyButton value={dryRunResult.sanitized_prompt} />
                </div>
                <pre className='bg-muted/20 max-h-32 overflow-auto rounded border p-2 font-mono text-xs whitespace-pre-wrap'>
                  {dryRunResult.sanitized_prompt || '-'}
                </pre>
              </div>
              <div className='space-y-1'>
                <div className='text-xs font-medium'>{t('Hits')}</div>
                {(dryRunResult.hits?.length ?? 0) === 0 ? (
                  <p className='text-muted-foreground text-xs'>
                    {t('No rules matched')}
                  </p>
                ) : (
                  <div className='space-y-1.5'>
                    {dryRunResult.hits.map((hit) => (
                      <div
                        key={`${hit.rule_id}-${hit.rule_name}-${hit.stage}-${hit.matched}`}
                        className='flex flex-wrap items-center justify-between gap-2 rounded border p-2 text-xs'
                      >
                        <span className='font-medium'>{hit.rule_name}</span>
                        <div className='flex gap-1'>
                          <Badge variant='outline'>
                            {translateOption(t, RULE_STAGE_LABELS, hit.stage)}
                          </Badge>
                          <Badge variant='secondary'>
                            {translateOption(t, RULE_ACTION_LABELS, hit.action)}
                          </Badge>
                          <Badge variant='outline'>{hit.matched}</Badge>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        )}

        {effective && (
          <Card>
            <CardHeader>
              <CardTitle className='flex items-center justify-between text-base'>
                <span>{t('Resolved Effective Policy')}</span>
                <Badge variant='outline'>
                  {translateOption(
                    t,
                    TARGET_TIER_LABELS,
                    effective.winning_tier || 'default'
                  )}
                </Badge>
              </CardTitle>
              <CardDescription>
                {t('Group Binding Mode')}:{' '}
                {translateOption(
                  t,
                  GROUP_BINDING_MODE_LABELS,
                  effective.group_binding_mode
                )}{' '}
                · {t('Effective Group')}: {effective.effective_group_key || '-'}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className='space-y-1.5 text-xs'>
                {Object.entries(effective.field_sources ?? {}).map(
                  ([field, src]) => (
                    <div
                      key={field}
                      className='flex items-center justify-between border-b py-1 last:border-0'
                    >
                      <span>
                        {translateOption(t, POLICY_FIELD_LABELS, field, field)}
                      </span>
                      <div className='flex items-center gap-2'>
                        <span className='font-medium'>
                          {formatEffectiveFieldValue(
                            t,
                            field,
                            effective[field as keyof EffectivePolicy]
                          )}
                        </span>
                        <Badge variant='outline'>
                          {translateOption(t, TARGET_TIER_LABELS, src, src)}
                        </Badge>
                      </div>
                    </div>
                  )
                )}
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  )
}
