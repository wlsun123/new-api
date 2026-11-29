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
import { useQuery } from '@tanstack/react-query'
import { Eye, EyeOff, FileDown, Lock, RefreshCw } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { CopyButton } from '@/components/copy-button'
import { Dialog } from '@/components/dialog'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { StatusBadge, type StatusVariant } from '@/components/status-badge'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import dayjs from '@/lib/dayjs'
import { toIntlLocale } from '@/i18n/languages'
import { formatBytes, formatNumber } from '@/lib/format'
import { useAuthStore } from '@/stores/auth-store'

import {
  fetchModelAuditArtifactBlob,
  getModelAuditEventPayload,
  listModelAuditEvents,
  MODEL_AUDIT_QUERY_KEYS,
} from '../api'
import type { ModelAuditArtifact, ModelAuditEvent } from '../types'

interface EventsTabProps {
  canReadPayload: boolean
}

function decisionVariant(decision: string): StatusVariant {
  switch (decision) {
    case 'block':
    case 'truncate':
      return 'danger'
    case 'redact':
      return 'warning'
    case 'bypass':
      return 'info'
    default:
      return 'success'
  }
}

function riskVariant(risk: string): StatusVariant {
  switch (risk) {
    case 'critical':
    case 'high':
      return 'danger'
    case 'medium':
      return 'warning'
    case 'low':
      return 'info'
    default:
      return 'neutral'
  }
}

function ArtifactPreview(props: { artifact: ModelAuditArtifact }) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [objectUrl, setObjectUrl] = useState<string | null>(null)
  const [revealed, setRevealed] = useState(false)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    return () => {
      if (objectUrl) URL.revokeObjectURL(objectUrl)
    }
  }, [objectUrl])

  const loadBlob = async () => {
    setLoading(true)
    try {
      const blob = await fetchModelAuditArtifactBlob(props.artifact.artifact_id)
      const url = URL.createObjectURL(blob)
      setObjectUrl(url)
    } finally {
      setLoading(false)
    }
  }

  const downloadBlob = async () => {
    const blob = await fetchModelAuditArtifactBlob(props.artifact.artifact_id)
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = props.artifact.filename || props.artifact.artifact_id
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <div className='space-y-2 rounded-md border p-3 text-xs'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div className='flex items-center gap-2'>
          <Badge variant='outline'>{props.artifact.media_type}</Badge>
          <span className='font-mono'>
            {props.artifact.filename || props.artifact.artifact_id}
          </span>
          <span className='text-muted-foreground'>
            {formatBytes(props.artifact.size_bytes, locale)}
          </span>
        </div>
        <div className='flex items-center gap-2'>
          {props.artifact.media_type === 'image' && (
            <Button
              size='xs'
              variant='outline'
              onClick={() => {
                if (!objectUrl) {
                  void loadBlob()
                }
                setRevealed((prev) => !prev)
              }}
              disabled={loading}
            >
              {revealed ? (
                <EyeOff className='mr-1 size-3' aria-hidden='true' />
              ) : (
                <Eye className='mr-1 size-3' aria-hidden='true' />
              )}
              {revealed ? t('Blur') : t('Reveal')}
            </Button>
          )}
          <Button size='xs' variant='outline' onClick={() => void downloadBlob()}>
            <FileDown className='mr-1 size-3' aria-hidden='true' />
            {t('Download')}
          </Button>
        </div>
      </div>

      {objectUrl && props.artifact.media_type === 'image' && (
        <img
          src={objectUrl}
          alt={props.artifact.filename || props.artifact.artifact_id}
          className={`max-h-56 rounded border object-contain transition ${
            revealed ? '' : 'blur-md'
          }`}
        />
      )}
    </div>
  )
}

export function EventsTab(props: EventsTabProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const viewerUsername = useAuthStore((s) => s.auth.user?.username ?? 'auditor')
  const [page, setPage] = useState(1)
  const [modelFilter, setModelFilter] = useState('')
  const [decisionFilter, setDecisionFilter] = useState('all')
  const [riskFilter, setRiskFilter] = useState('all')
  const [selectedEvent, setSelectedEvent] = useState<ModelAuditEvent | null>(
    null
  )

  const queryParams = {
    p: page,
    page_size: 20,
    model: modelFilter.trim() || undefined,
    sync_decision: decisionFilter === 'all' ? undefined : decisionFilter,
    risk_level: riskFilter === 'all' ? undefined : riskFilter,
  }

  const eventsQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.events(queryParams),
    queryFn: () => listModelAuditEvents(queryParams),
  })

  const payloadQuery = useQuery({
    queryKey: ['model-audit', 'payload', selectedEvent?.event_id ?? ''],
    queryFn: () => {
      if (!selectedEvent) {
        return Promise.reject(new Error('No event selected'))
      }
      return getModelAuditEventPayload(selectedEvent.event_id)
    },
    enabled: !!selectedEvent && props.canReadPayload,
    retry: false,
  })

  const items = eventsQuery.data?.items ?? []
  const total = eventsQuery.data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / 20))

  const payloadObj =
    payloadQuery.data?.payload && typeof payloadQuery.data.payload === 'object'
      ? (payloadQuery.data.payload as Record<string, string>)
      : null

  const renderEventsContent = () => {
    if (eventsQuery.isLoading) {
      return <LoadingState />
    }
    if (eventsQuery.isError) {
      return (
        <ErrorState
          description={t('Failed to load audit events')}
          onRetry={() => void eventsQuery.refetch()}
        />
      )
    }
    if (items.length === 0) {
      return <EmptyState title={t('No audit events found')} />
    }
    return (
      <div className='rounded-md border'>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('Time')}</TableHead>
              <TableHead>{t('User')}</TableHead>
              <TableHead>{t('Model')}</TableHead>
              <TableHead>{t('Sync / Async')}</TableHead>
              <TableHead>{t('Risk')}</TableHead>
              <TableHead>{t('Latency')}</TableHead>
              <TableHead className='text-right'>{t('Actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((ev) => (
              <TableRow key={ev.event_id}>
                <TableCell className='whitespace-nowrap text-xs text-muted-foreground'>
                  {dayjs.unix(ev.created_at).format('YYYY-MM-DD HH:mm:ss')}
                </TableCell>
                <TableCell>
                  <div className='text-sm font-medium'>
                    {ev.username || `#${ev.user_id}`}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {ev.group_name || '-'}
                  </div>
                </TableCell>
                <TableCell className='font-mono text-xs'>
                  {ev.model_name}
                </TableCell>
                <TableCell>
                  <div className='flex flex-wrap gap-1'>
                    <StatusBadge
                      variant={decisionVariant(ev.sync_decision)}
                      label={ev.sync_decision}
                    />
                    {ev.async_decision && ev.async_decision !== 'none' && (
                      <Badge variant='outline'>{ev.async_decision}</Badge>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <StatusBadge
                    variant={riskVariant(ev.risk_level)}
                    label={ev.risk_level || 'none'}
                  />
                </TableCell>
                <TableCell className='text-xs'>
                  {formatNumber(ev.latency_ms, locale)} ms
                </TableCell>
                <TableCell className='text-right'>
                  <Button
                    size='xs'
                    variant='outline'
                    disabled={!props.canReadPayload}
                    onClick={() => setSelectedEvent(ev)}
                  >
                    {t('Inspect Payload')}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    )
  }

  const renderPayloadBody = () => {
    if (payloadQuery.isLoading) {
      return <LoadingState />
    }
    if (payloadQuery.isError) {
      return <ErrorState description={t('Unable to decrypt event payload')} />
    }
    return (
      <div className='relative space-y-4'>
        <div className='pointer-events-none select-none rounded bg-muted/40 px-3 py-1.5 text-center text-[11px] text-muted-foreground'>
          {t('Audited Access Watermark')}: {viewerUsername} ·{' '}
          {dayjs().format('YYYY-MM-DD HH:mm:ss')}
        </div>

        {selectedEvent?.hit_rules_json && (
          <div className='space-y-1'>
            <div className='text-xs font-medium'>{t('Matched Rules')}</div>
            <pre className='max-h-32 overflow-auto rounded border bg-muted/30 p-2 font-mono text-xs'>
              {selectedEvent.hit_rules_json}
            </pre>
          </div>
        )}

        <Tabs defaultValue='sanitized'>
          <TabsList>
            <TabsTrigger value='sanitized'>
              {t('Sanitized Request')}
            </TabsTrigger>
            <TabsTrigger value='raw'>{t('Raw Request')}</TabsTrigger>
            <TabsTrigger value='response'>{t('Response')}</TabsTrigger>
          </TabsList>
          <TabsContent value='sanitized' className='space-y-2'>
            <div className='flex justify-end'>
              <CopyButton
                value={
                  payloadObj?.request_sanitized ??
                  selectedEvent?.input_snippet ??
                  ''
                }
              />
            </div>
            <pre className='max-h-60 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
              {payloadObj?.request_sanitized ??
                selectedEvent?.input_snippet ??
                t('No captured request payload')}
            </pre>
          </TabsContent>
          <TabsContent value='raw'>
            <pre className='max-h-60 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
              {payloadObj?.request_raw ?? t('Raw payload not retained')}
            </pre>
          </TabsContent>
          <TabsContent value='response'>
            <pre className='max-h-60 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
              {payloadObj?.response ??
                selectedEvent?.output_snippet ??
                t('No captured response payload')}
            </pre>
          </TabsContent>
        </Tabs>

        {(payloadQuery.data?.artifacts?.length ?? 0) > 0 && (
          <div className='space-y-2'>
            <div className='text-xs font-medium'>
              {t('Multimodal Artifacts')}
            </div>
            {payloadQuery.data?.artifacts.map((art) => (
              <ArtifactPreview key={art.artifact_id} artifact={art} />
            ))}
          </div>
        )}
      </div>
    )
  }

  return (
    <div className='space-y-4'>
      {/* Filters */}
      <div className='flex flex-wrap items-center gap-2'>
        <Input
          className='w-48'
          placeholder={t('Filter by model')}
          value={modelFilter}
          onChange={(e) => {
            setModelFilter(e.target.value)
            setPage(1)
          }}
        />
        <Select
          value={decisionFilter}
          onValueChange={(v) => {
            setDecisionFilter(v ?? 'all')
            setPage(1)
          }}
        >
          <SelectTrigger className='w-40' aria-label={t('Sync Decision')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value='all'>{t('All Decisions')}</SelectItem>
            <SelectItem value='allow'>allow</SelectItem>
            <SelectItem value='redact'>redact</SelectItem>
            <SelectItem value='block'>block</SelectItem>
            <SelectItem value='truncate'>truncate</SelectItem>
            <SelectItem value='bypass'>bypass</SelectItem>
          </SelectContent>
        </Select>
        <Select
          value={riskFilter}
          onValueChange={(v) => {
            setRiskFilter(v ?? 'all')
            setPage(1)
          }}
        >
          <SelectTrigger className='w-36' aria-label={t('Risk Level')}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value='all'>{t('All Risks')}</SelectItem>
            <SelectItem value='critical'>critical</SelectItem>
            <SelectItem value='high'>high</SelectItem>
            <SelectItem value='medium'>medium</SelectItem>
            <SelectItem value='low'>low</SelectItem>
            <SelectItem value='none'>none</SelectItem>
          </SelectContent>
        </Select>
        <Button
          variant='outline'
          size='sm'
          onClick={() => void eventsQuery.refetch()}
        >
          <RefreshCw className='mr-1.5 size-4' aria-hidden='true' />
          {t('Refresh')}
        </Button>
      </div>

      {!props.canReadPayload && (
        <Alert>
          <Lock className='size-4' aria-hidden='true' />
          <AlertDescription>
            {t(
              'Raw payload decryption requires the model_audit:payload_read permission. Masked event summaries remain visible.'
            )}
          </AlertDescription>
        </Alert>
      )}

      {renderEventsContent()}

      {/* Pagination */}
      {total > 20 && (
        <div className='flex items-center justify-between text-xs text-muted-foreground'>
          <span>
            {t('Page {{page}} of {{totalPages}}', { page, totalPages })}
          </span>
          <div className='flex gap-2'>
            <Button
              size='xs'
              variant='outline'
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              {t('Previous')}
            </Button>
            <Button
              size='xs'
              variant='outline'
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
            >
              {t('Next')}
            </Button>
          </div>
        </div>
      )}

      {/* Forensics Dialog */}
      <Dialog
        open={!!selectedEvent}
        onOpenChange={(open) => {
          if (!open) setSelectedEvent(null)
        }}
        title={t('Audit Forensics Payload')}
        description={
          selectedEvent
            ? `${selectedEvent.event_id} · ${selectedEvent.model_name}`
            : undefined
        }
      >
        {renderPayloadBody()}
      </Dialog>
    </div>
  )
}
