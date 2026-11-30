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
import { RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Dialog } from '@/components/dialog'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { StatusBadge, type StatusVariant } from '@/components/status-badge'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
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
  actionModelAuditAlert,
  type AlertQuickAction,
  listModelAuditAlerts,
  MODEL_AUDIT_QUERY_KEYS,
  updateModelAuditAlert,
} from '../api'
import {
  ALERT_STATUS_LABELS,
  ALERT_TYPE_LABELS,
  RISK_LEVEL_LABELS,
  translateOption,
} from '../labels'
import type { ModelAuditAlert } from '../types'

interface AlertsTabProps {
  canManage: boolean
}

function alertStatusVariant(status: ModelAuditAlert['status']): StatusVariant {
  switch (status) {
    case 'open':
      return 'danger'
    case 'ack':
      return 'warning'
    case 'resolved':
      return 'success'
    default:
      return 'neutral'
  }
}

export function AlertsTab(props: AlertsTabProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [statusFilter, setStatusFilter] = useState('all')
  const [reviewing, setReviewing] = useState<ModelAuditAlert | null>(null)
  const [nextStatus, setNextStatus] =
    useState<ModelAuditAlert['status']>('resolved')
  const [reviewNote, setReviewNote] = useState('')
  const [confirmAction, setConfirmAction] = useState<{
    id: number
    action: AlertQuickAction
    label: string
  } | null>(null)

  const params = {
    p: 1,
    page_size: 50,
    status: statusFilter === 'all' ? undefined : statusFilter,
  }

  const alertsQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.alerts(params),
    queryFn: () => listModelAuditAlerts(params),
    enabled: props.canManage,
  })

  const updateMutation = useMutation({
    mutationFn: (arg: {
      id: number
      status: ModelAuditAlert['status']
      review_note?: string
    }) =>
      updateModelAuditAlert(arg.id, {
        status: arg.status,
        review_note: arg.review_note,
      }),
    onSuccess: () => {
      toast.success(t('Alert updated'))
      setReviewing(null)
      setReviewNote('')
      void queryClient.invalidateQueries({ queryKey: ['model-audit'] })
    },
    onError: (err) => handleServerError(err),
  })

  const quickActionMutation = useMutation({
    mutationFn: (arg: { id: number; action: AlertQuickAction }) =>
      actionModelAuditAlert(arg.id, { action: arg.action }),
    onSuccess: () => {
      toast.success(t('Alert action executed'))
      setConfirmAction(null)
      void queryClient.invalidateQueries({ queryKey: ['model-audit'] })
    },
    onError: (err) => handleServerError(err),
  })

  if (!props.canManage) {
    return (
      <EmptyState
        title={t('Permission required')}
        description={t(
          'Managing alerts requires the model_audit:alert_manage permission.'
        )}
      />
    )
  }

  const items = alertsQuery.data?.items ?? []

  const renderAlertsContent = () => {
    if (alertsQuery.isLoading) {
      return <LoadingState />
    }
    if (alertsQuery.isError) {
      return (
        <ErrorState
          description={t('Failed to load alerts')}
          onRetry={() => void alertsQuery.refetch()}
        />
      )
    }
    if (items.length === 0) {
      return <EmptyState title={t('No alerts found')} />
    }
    return (
      <div className='rounded-md border'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('Time')}</TableHead>
              <TableHead>{t('Type')}</TableHead>
              <TableHead>{t('Severity')}</TableHead>
              <TableHead>{t('Status')}</TableHead>
              <TableHead>{t('Summary')}</TableHead>
              <TableHead className='text-right'>{t('Actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((alert) => (
              <TableRow key={alert.id}>
                <TableCell className='text-muted-foreground text-xs whitespace-nowrap'>
                  {dayjs.unix(alert.created_at).format('YYYY-MM-DD HH:mm:ss')}
                </TableCell>
                <TableCell>
                  <Badge variant='outline'>
                    {translateOption(t, ALERT_TYPE_LABELS, alert.alert_type)}
                  </Badge>
                </TableCell>
                <TableCell>
                  <StatusBadge
                    variant={
                      alert.severity === 'critical' || alert.severity === 'high'
                        ? 'danger'
                        : 'warning'
                    }
                    label={translateOption(
                      t,
                      RISK_LEVEL_LABELS,
                      alert.severity
                    )}
                  />
                </TableCell>
                <TableCell>
                  <StatusBadge
                    variant={alertStatusVariant(alert.status)}
                    label={translateOption(
                      t,
                      ALERT_STATUS_LABELS,
                      alert.status
                    )}
                  />
                </TableCell>
                <TableCell className='max-w-md text-xs'>
                  <div>{alert.summary}</div>
                  {alert.review_note && (
                    <div className='text-muted-foreground mt-1'>
                      {t('Note')}: {alert.review_note}
                    </div>
                  )}
                </TableCell>
                <TableCell className='text-right'>
                  <div className='flex flex-wrap justify-end gap-1'>
                    {alert.status === 'open' && (
                      <Button
                        size='xs'
                        variant='outline'
                        onClick={() =>
                          updateMutation.mutate({
                            id: alert.id,
                            status: 'ack',
                          })
                        }
                      >
                        {t('Acknowledge')}
                      </Button>
                    )}
                    <Button
                      size='xs'
                      variant='outline'
                      onClick={() =>
                        quickActionMutation.mutate({
                          id: alert.id,
                          action: 'whitelist_false_positive',
                        })
                      }
                      disabled={quickActionMutation.isPending}
                    >
                      {t('Whitelist FP')}
                    </Button>
                    <Button
                      size='xs'
                      variant='outline'
                      onClick={() =>
                        quickActionMutation.mutate({
                          id: alert.id,
                          action: 'rate_limit',
                        })
                      }
                      disabled={quickActionMutation.isPending}
                    >
                      {t('Temp Rate Limit')}
                    </Button>
                    {alert.target_token_id > 0 && (
                      <Button
                        size='xs'
                        variant='destructive'
                        onClick={() =>
                          setConfirmAction({
                            id: alert.id,
                            action: 'freeze_token',
                            label: t('Freeze Token'),
                          })
                        }
                      >
                        {t('Freeze Token')}
                      </Button>
                    )}
                    {(alert.target_user_id > 0 ||
                      alert.target_token_id > 0) && (
                      <Button
                        size='xs'
                        variant='outline'
                        onClick={() =>
                          setConfirmAction({
                            id: alert.id,
                            action: 'revoke_exemptions',
                            label: t('Revoke Exemptions'),
                          })
                        }
                      >
                        {t('Revoke Exemptions')}
                      </Button>
                    )}
                    <Button
                      size='xs'
                      variant='outline'
                      onClick={() => {
                        setReviewing(alert)
                        setNextStatus('resolved')
                        setReviewNote(alert.review_note || '')
                      }}
                    >
                      {t('Review')}
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    )
  }

  return (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center gap-2'>
        <Select
          value={statusFilter}
          onValueChange={(v) => setStatusFilter(v ?? 'all')}
        >
          <SelectTrigger className='w-44' aria-label={t('Alert status')}>
            <SelectValue>
              {statusFilter === 'all'
                ? t('All Statuses')
                : translateOption(t, ALERT_STATUS_LABELS, statusFilter)}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value='all'>{t('All Statuses')}</SelectItem>
            <SelectItem value='open'>
              {translateOption(t, ALERT_STATUS_LABELS, 'open')}
            </SelectItem>
            <SelectItem value='ack'>
              {translateOption(t, ALERT_STATUS_LABELS, 'ack')}
            </SelectItem>
            <SelectItem value='resolved'>
              {translateOption(t, ALERT_STATUS_LABELS, 'resolved')}
            </SelectItem>
            <SelectItem value='false_positive'>
              {translateOption(t, ALERT_STATUS_LABELS, 'false_positive')}
            </SelectItem>
          </SelectContent>
        </Select>
        <Button
          variant='outline'
          size='sm'
          onClick={() => void alertsQuery.refetch()}
        >
          <RefreshCw className='mr-1.5 size-4' aria-hidden='true' />
          {t('Refresh')}
        </Button>
      </div>

      {renderAlertsContent()}

      <Dialog
        open={!!reviewing}
        onOpenChange={(open) => {
          if (!open) setReviewing(null)
        }}
        title={t('Review Alert')}
        footer={
          <>
            <Button variant='outline' onClick={() => setReviewing(null)}>
              {t('Cancel')}
            </Button>
            <Button
              disabled={updateMutation.isPending}
              onClick={() => {
                if (!reviewing) return
                updateMutation.mutate({
                  id: reviewing.id,
                  status: nextStatus,
                  review_note: reviewNote,
                })
              }}
            >
              {t('Save')}
            </Button>
          </>
        }
      >
        <div className='space-y-4'>
          <div className='space-y-1.5'>
            <Label>{t('Status')}</Label>
            <Select
              value={nextStatus}
              onValueChange={(v) =>
                setNextStatus((v as ModelAuditAlert['status']) ?? 'resolved')
              }
            >
              <SelectTrigger>
                <SelectValue>
                  {translateOption(t, ALERT_STATUS_LABELS, nextStatus)}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='ack'>
                  {translateOption(t, ALERT_STATUS_LABELS, 'ack')}
                </SelectItem>
                <SelectItem value='resolved'>
                  {translateOption(t, ALERT_STATUS_LABELS, 'resolved')}
                </SelectItem>
                <SelectItem value='false_positive'>
                  {translateOption(t, ALERT_STATUS_LABELS, 'false_positive')}
                </SelectItem>
                <SelectItem value='open'>
                  {translateOption(t, ALERT_STATUS_LABELS, 'open')}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className='space-y-1.5'>
            <Label>{t('Review Note')}</Label>
            <Textarea
              value={reviewNote}
              onChange={(e) => setReviewNote(e.target.value)}
              placeholder={t(
                'Record resolution or false positive justification'
              )}
            />
          </div>
        </div>
      </Dialog>

      <ConfirmDialog
        open={!!confirmAction}
        onOpenChange={(open) => {
          if (!open) setConfirmAction(null)
        }}
        destructive
        title={confirmAction?.label ?? t('Confirm')}
        desc={t('Execute {{action}} for this security alert?', {
          action: confirmAction?.label ?? '',
        })}
        isLoading={quickActionMutation.isPending}
        handleConfirm={() => {
          if (confirmAction) {
            quickActionMutation.mutate({
              id: confirmAction.id,
              action: confirmAction.action,
            })
          }
        }}
      />
    </div>
  )
}
