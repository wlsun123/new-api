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
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  ExternalLink,
  Eye,
  EyeOff,
  FileAudio,
  FileDown,
  FileImage,
  FileText,
  FileVideo,
  Lock,
  MessageSquareText,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  User,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { CopyButton } from '@/components/copy-button'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { StatusBadge, type StatusVariant } from '@/components/status-badge'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { toIntlLocale } from '@/i18n/languages'
import dayjs from '@/lib/dayjs'
import { formatBytes, formatNumber } from '@/lib/format'
import { getServerErrorMessage } from '@/lib/server-error-message'
import { cn } from '@/lib/utils'
import { useAuthStore } from '@/stores/auth-store'

import {
  fetchModelAuditArtifactBlob,
  getModelAuditEventPayload,
  MODEL_AUDIT_QUERY_KEYS,
  searchModelAuditDataLookup,
} from '../api'
import {
  DECISION_LABELS,
  MEDIA_TYPE_LABELS,
  RISK_LEVEL_LABELS,
  translateOption,
} from '../labels'
import type { DataLookupType, ModelAuditDataLookupItem } from '../types'

interface DataLookupTabProps {
  canReadPayload: boolean
  onInspectEventUser?: (userId: number) => void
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

function renderDataTypeIcon(dataType: string) {
  switch (dataType) {
    case 'image':
      return <FileImage className='size-4 text-sky-500' aria-hidden='true' />
    case 'audio':
      return <FileAudio className='size-4 text-amber-500' aria-hidden='true' />
    case 'video':
      return <FileVideo className='size-4 text-purple-500' aria-hidden='true' />
    case 'file':
      return <FileText className='size-4 text-emerald-500' aria-hidden='true' />
    default:
      return (
        <MessageSquareText
          className='size-4 text-muted-foreground'
          aria-hidden='true'
        />
      )
  }
}

function formatHitRules(raw: string): string {
  if (!raw) return ''
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
  }
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

function ArtifactOnlinePreview(props: {
  item: ModelAuditDataLookupItem
  canReadPayload: boolean
}) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [objectUrl, setObjectUrl] = useState<string | null>(null)
  const [decodedText, setDecodedText] = useState<string>('')
  const [loading, setLoading] = useState(false)
  const [revealed, setRevealed] = useState(!props.item.is_sensitive)

  useEffect(() => {
    setRevealed(!props.item.is_sensitive)
    setDecodedText('')
    setObjectUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev)
      return null
    })
  }, [props.item.item_id, props.item.is_sensitive])

  useEffect(() => {
    return () => {
      if (objectUrl) URL.revokeObjectURL(objectUrl)
    }
  }, [objectUrl])

  const artifactId = props.item.artifact_id || props.item.item_id
  const filename = props.item.filename || artifactId
  const isPdf =
    props.item.mime_type === 'application/pdf' ||
    filename.toLowerCase().endsWith('.pdf')
  const isTextLike =
    props.item.mime_type.startsWith('text/') ||
    props.item.mime_type === 'application/json'

  const loadPreview = async () => {
    if (!props.canReadPayload) return
    setLoading(true)
    try {
      const blob = await fetchModelAuditArtifactBlob(artifactId, false)
      const url = URL.createObjectURL(blob)
      setObjectUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev)
        return url
      })
      if (isTextLike) {
        const text = await blob.text()
        setDecodedText(text)
      }
    } catch (err) {
      toast.error(
        getServerErrorMessage(err, t('Failed to load attachment preview'))
      )
    } finally {
      setLoading(false)
    }
  }

  const handleDownload = async () => {
    if (!props.canReadPayload) return
    try {
      const blob = await fetchModelAuditArtifactBlob(artifactId, true)
      triggerBlobDownload(blob, filename)
    } catch (err) {
      toast.error(
        getServerErrorMessage(err, t('Failed to download attachment'))
      )
    }
  }

  let previewButtonLabel = t('Load Online Preview')
  if (loading) {
    previewButtonLabel = t('Loading...')
  } else if (objectUrl) {
    previewButtonLabel = t('Reload Preview')
  }

  return (
    <div className='space-y-3'>
      <div className='flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 p-3 text-xs'>
        <div className='space-y-1'>
          <div className='flex flex-wrap items-center gap-2'>
            {renderDataTypeIcon(props.item.data_type)}
            <span className='font-mono font-medium'>{filename}</span>
            <Badge variant='outline'>{props.item.mime_type || '-'}</Badge>
            <span className='text-muted-foreground'>
              {formatBytes(props.item.size_bytes, locale)}
            </span>
          </div>
          {props.item.sha256 && (
            <div className='flex items-center gap-1.5 text-[11px] text-muted-foreground'>
              <span>SHA-256:</span>
              <span className='font-mono'>
                {props.item.sha256.slice(0, 16)}...
              </span>
              <CopyButton value={props.item.sha256} />
            </div>
          )}
        </div>
        <div className='flex flex-wrap items-center gap-2'>
          {props.item.data_type === 'image' && objectUrl && (
            <Button
              size='xs'
              variant='outline'
              onClick={() => setRevealed((prev) => !prev)}
            >
              {revealed ? (
                <EyeOff className='mr-1 size-3' aria-hidden='true' />
              ) : (
                <Eye className='mr-1 size-3' aria-hidden='true' />
              )}
              {revealed ? t('Blur') : t('Reveal')}
            </Button>
          )}
          <Button
            size='xs'
            variant='outline'
            disabled={!props.canReadPayload || loading}
            onClick={() => void loadPreview()}
          >
            <Eye className='mr-1 size-3' aria-hidden='true' />
            {previewButtonLabel}
          </Button>
          {objectUrl && (
            <Button
              size='xs'
              variant='outline'
              onClick={() =>
                window.open(objectUrl, '_blank', 'noopener,noreferrer')
              }
            >
              <ExternalLink className='mr-1 size-3' aria-hidden='true' />
              {t('Open in New Tab')}
            </Button>
          )}
          <Button
            size='xs'
            disabled={!props.canReadPayload}
            onClick={() => void handleDownload()}
          >
            <FileDown className='mr-1 size-3' aria-hidden='true' />
            {t('Download')}
          </Button>
        </div>
      </div>

      {objectUrl && props.item.data_type === 'image' && (
        <div className='flex justify-center rounded-md border bg-muted/10 p-3'>
          <img
            src={objectUrl}
            alt={filename}
            className={cn(
              'max-h-80 rounded border object-contain transition',
              revealed ? '' : 'blur-md'
            )}
          />
        </div>
      )}

      {objectUrl && props.item.data_type === 'audio' && (
        <div className='rounded-md border bg-muted/10 p-3'>
          <audio controls src={objectUrl} className='w-full' />
        </div>
      )}

      {objectUrl && props.item.data_type === 'video' && (
        <div className='rounded-md border bg-muted/10 p-3'>
          <video
            controls
            src={objectUrl}
            className='max-h-80 w-full rounded border'
          />
        </div>
      )}

      {objectUrl && props.item.data_type === 'file' && isPdf && (
        <div className='overflow-hidden rounded-md border bg-muted/10'>
          <object
            data={objectUrl}
            type='application/pdf'
            aria-label={filename}
            className='h-96 w-full bg-white'
          >
            <div className='p-4 text-xs text-muted-foreground'>
              {t('Extracted Document Text')}
            </div>
          </object>
        </div>
      )}

      {objectUrl && decodedText && (
        <div className='space-y-1'>
          <div className='text-xs font-medium'>{t('File Content Preview')}</div>
          <pre className='max-h-64 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
            {decodedText}
          </pre>
        </div>
      )}

      {props.item.extracted_text && (
        <div className='space-y-1'>
          <div className='text-xs font-medium text-muted-foreground'>
            {t('Extracted Document Text')}
          </div>
          <pre className='max-h-48 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
            {props.item.extracted_text}
          </pre>
        </div>
      )}
    </div>
  )
}

function TextPayloadPreview(props: {
  item: ModelAuditDataLookupItem
  canReadPayload: boolean
}) {
  const { t } = useTranslation()
  const payloadQuery = useQuery({
    queryKey: ['model-audit', 'data-lookup-payload', props.item.event_id],
    queryFn: () => getModelAuditEventPayload(props.item.event_id),
    enabled: props.canReadPayload && !!props.item.event_id,
    retry: false,
  })

  if (!props.canReadPayload) {
    return (
      <div className='space-y-2'>
        <div className='text-xs font-medium text-muted-foreground'>
          {t('Masked Summary')}
        </div>
        <pre className='max-h-48 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
          {props.item.input_snippet || t('No captured request payload')}
        </pre>
      </div>
    )
  }

  if (payloadQuery.isLoading) {
    return <LoadingState />
  }

  if (payloadQuery.isError) {
    return <ErrorState description={t('Unable to decrypt event payload')} />
  }

  const payloadObj =
    payloadQuery.data?.payload && typeof payloadQuery.data.payload === 'object'
      ? (payloadQuery.data.payload as Record<string, string>)
      : null

  const downloadJson = () => {
    const content = JSON.stringify(
      {
        event_id: props.item.event_id,
        request_id: props.item.request_id,
        username: props.item.username,
        audit_department: props.item.audit_department,
        model_name: props.item.model_name,
        actual_model: props.item.actual_model,
        sync_decision: props.item.sync_decision,
        risk_level: props.item.risk_level,
        payload: payloadObj ?? {
          request_sanitized: props.item.input_snippet,
          response: props.item.output_snippet,
        },
      },
      null,
      2
    )
    const blob = new Blob([content], { type: 'application/json;charset=utf-8' })
    triggerBlobDownload(blob, `${props.item.event_id}.json`)
  }

  return (
    <div className='space-y-3'>
      <div className='flex justify-end'>
        <Button size='xs' onClick={downloadJson}>
          <FileDown className='mr-1 size-3' aria-hidden='true' />
          {t('Download JSON')}
        </Button>
      </div>
      <Tabs defaultValue='sanitized'>
        <TabsList>
          <TabsTrigger value='sanitized'>{t('Sanitized Request')}</TabsTrigger>
          <TabsTrigger value='raw'>{t('Raw Request')}</TabsTrigger>
          <TabsTrigger value='response'>{t('Response')}</TabsTrigger>
        </TabsList>
        <TabsContent value='sanitized'>
          <pre className='max-h-56 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
            {payloadObj?.request_sanitized ||
              props.item.input_snippet ||
              t('No captured request payload')}
          </pre>
        </TabsContent>
        <TabsContent value='raw'>
          <pre className='max-h-56 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
            {payloadObj?.request_raw || t('Raw payload not retained')}
          </pre>
        </TabsContent>
        <TabsContent value='response'>
          <pre className='max-h-56 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs whitespace-pre-wrap'>
            {payloadObj?.response ||
              props.item.output_snippet ||
              t('No captured response payload')}
          </pre>
        </TabsContent>
      </Tabs>
    </div>
  )
}

export function DataLookupTab(props: DataLookupTabProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const viewerUsername = useAuthStore((s) => s.auth.user?.username ?? 'auditor')

  const [dataType, setDataType] = useState<DataLookupType>('all')
  const [keyword, setKeyword] = useState('')
  const [department, setDepartment] = useState('')
  const [modelFilter, setModelFilter] = useState('')
  const [decisionFilter, setDecisionFilter] = useState('all')
  const [page, setPage] = useState(1)
  const [selectedId, setSelectedId] = useState<string>('')

  const queryParams = {
    p: page,
    page_size: 20,
    data_type: dataType,
    keyword: keyword.trim() || undefined,
    audit_department: department.trim() || undefined,
    model: modelFilter.trim() || undefined,
    sync_decision: decisionFilter === 'all' ? undefined : decisionFilter,
  }

  const lookupQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.dataLookup(queryParams),
    queryFn: () => searchModelAuditDataLookup(queryParams),
  })

  const items = lookupQuery.data?.items ?? []
  const total = lookupQuery.data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / 20))

  const selectedItem =
    items.find((it) => it.item_id === selectedId) ?? items[0] ?? null

  const dataTypeChoices: Array<{ value: DataLookupType; label: string }> = [
    { value: 'all', label: t('All Data Types') },
    { value: 'file', label: t('Documents') },
    { value: 'image', label: t('Images') },
    { value: 'audio', label: t('Audio') },
    { value: 'video', label: t('Video') },
    { value: 'text', label: t('Text Payloads') },
  ]

  const renderList = () => {
    if (lookupQuery.isLoading) {
      return <LoadingState />
    }
    if (lookupQuery.isError) {
      return (
        <ErrorState
          description={t('Failed to search audit data lineage')}
          onRetry={() => void lookupQuery.refetch()}
        />
      )
    }
    if (items.length === 0) {
      return <EmptyState title={t('No matching data records found')} />
    }
    return (
      <div className='space-y-2'>
        {items.map((it) => {
          const active = selectedItem?.item_id === it.item_id
          return (
            <button
              key={`${it.kind}:${it.item_id}`}
              type='button'
              onClick={() => setSelectedId(it.item_id)}
              className={cn(
                'hover:bg-accent/50 w-full rounded-lg border p-3 text-left transition-colors',
                active
                  ? 'border-primary bg-primary/5 ring-primary/30 ring-1'
                  : 'bg-card'
              )}
            >
              <div className='flex items-start justify-between gap-2'>
                <div className='flex min-w-0 items-center gap-2'>
                  {renderDataTypeIcon(it.data_type)}
                  <span className='truncate font-mono text-xs font-medium'>
                    {it.filename || it.item_id}
                  </span>
                </div>
                <StatusBadge
                  variant={decisionVariant(it.sync_decision)}
                  label={translateOption(t, DECISION_LABELS, it.sync_decision)}
                />
              </div>

              <div className='text-muted-foreground mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]'>
                <span>
                  {it.username || `#${it.user_id}`}
                  {it.audit_department ? ` (${it.audit_department})` : ''}
                </span>
                <span>→ {it.actual_model || it.model_name || '-'}</span>
                <span>{formatBytes(it.size_bytes, locale)}</span>
                <span>{dayjs.unix(it.created_at).format('MM-DD HH:mm:ss')}</span>
              </div>
            </button>
          )
        })}

        {total > 20 && (
          <div className='text-muted-foreground flex items-center justify-between pt-2 text-xs'>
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
      </div>
    )
  }

  return (
    <div className='space-y-4'>
      {/* Data Type Quick Pills */}
      <div className='flex flex-wrap items-center gap-2'>
        {dataTypeChoices.map((choice) => (
          <Button
            key={choice.value}
            size='sm'
            variant={dataType === choice.value ? 'default' : 'outline'}
            onClick={() => {
              setDataType(choice.value)
              setPage(1)
            }}
          >
            {choice.label}
          </Button>
        ))}
      </div>

      {/* Filters */}
      <div className='flex flex-wrap items-center gap-2'>
        <Input
          className='w-60'
          placeholder={t('Search filename, SHA-256, content, event ID')}
          value={keyword}
          onChange={(e) => {
            setKeyword(e.target.value)
            setPage(1)
          }}
        />
        <Input
          className='w-44'
          placeholder={t('Filter by department')}
          value={department}
          onChange={(e) => {
            setDepartment(e.target.value)
            setPage(1)
          }}
        />
        <Input
          className='w-40'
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
          <SelectTrigger className='w-36' aria-label={t('Sync Decision')}>
            <SelectValue>
              {decisionFilter === 'all'
                ? t('All Decisions')
                : translateOption(t, DECISION_LABELS, decisionFilter)}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value='all'>{t('All Decisions')}</SelectItem>
            <SelectItem value='allow'>
              {translateOption(t, DECISION_LABELS, 'allow')}
            </SelectItem>
            <SelectItem value='redact'>
              {translateOption(t, DECISION_LABELS, 'redact')}
            </SelectItem>
            <SelectItem value='block'>
              {translateOption(t, DECISION_LABELS, 'block')}
            </SelectItem>
            <SelectItem value='truncate'>
              {translateOption(t, DECISION_LABELS, 'truncate')}
            </SelectItem>
            <SelectItem value='bypass'>
              {translateOption(t, DECISION_LABELS, 'bypass')}
            </SelectItem>
          </SelectContent>
        </Select>
        <Button
          variant='outline'
          size='sm'
          onClick={() => void lookupQuery.refetch()}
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

      <div className='grid gap-4 lg:grid-cols-12'>
        {/* Left List */}
        <div className='space-y-2 lg:col-span-5'>
          <div className='text-muted-foreground flex items-center justify-between text-xs'>
            <span>{t('Matched Data Assets')}</span>
            <span>{formatNumber(total, locale)}</span>
          </div>
          {renderList()}
        </div>

        {/* Right Detail & Lineage */}
        <div className='lg:col-span-7'>
          {!selectedItem ? (
            <Card>
              <CardContent className='py-12'>
                <EmptyState
                  title={t('Select a data item to inspect lineage and preview')}
                />
              </CardContent>
            </Card>
          ) : (
            <div className='space-y-4'>
              {/* Watermark */}
              <div className='bg-muted/40 text-muted-foreground pointer-events-none rounded px-3 py-1.5 text-center text-[11px] select-none'>
                {t('Audited Access Watermark')}: {viewerUsername} ·{' '}
                {dayjs().format('YYYY-MM-DD HH:mm:ss')}
              </div>

              {/* Transmission Path & Details Card */}
              <Card>
                <CardHeader className='flex flex-row flex-wrap items-start justify-between gap-2 space-y-0'>
                  <div>
                    <CardTitle className='flex items-center gap-2 text-base'>
                      {renderDataTypeIcon(selectedItem.data_type)}
                      <span className='font-mono'>
                        {selectedItem.filename || selectedItem.item_id}
                      </span>
                      <Badge variant='outline'>
                        {translateOption(
                          t,
                          MEDIA_TYPE_LABELS,
                          selectedItem.data_type
                        )}
                      </Badge>
                    </CardTitle>
                    <CardDescription className='mt-1 font-mono text-xs'>
                      {t('Event ID')}: {selectedItem.event_id} ·{' '}
                      {t('Request ID')}: {selectedItem.request_id || '-'}
                    </CardDescription>
                  </div>
                  {props.onInspectEventUser && selectedItem.user_id > 0 && (
                    <Button
                      size='xs'
                      variant='outline'
                      onClick={() =>
                        props.onInspectEventUser?.(selectedItem.user_id)
                      }
                    >
                      {t('Filter User in Audit Events')}
                    </Button>
                  )}
                </CardHeader>

                <CardContent className='space-y-4'>
                  {/* Final Upstream Status Banner */}
                  {selectedItem.sync_decision === 'block' ? (
                    <div className='flex items-center gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive'>
                      <ShieldAlert
                        className='size-4 shrink-0'
                        aria-hidden='true'
                      />
                      <div>
                        <div className='font-semibold'>
                          {t(
                            'Blocked at Gateway (Not Submitted to Upstream Model)'
                          )}
                        </div>
                        <div>
                          {t('Requested Model')}:{' '}
                          <span className='font-mono'>
                            {selectedItem.model_name || '-'}
                          </span>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className='flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-700 dark:text-emerald-300'>
                      <CheckCircle2
                        className='size-4 shrink-0'
                        aria-hidden='true'
                      />
                      <div>
                        <div className='font-semibold'>
                          {selectedItem.sync_decision === 'truncate'
                            ? t('Submitted Upstream & Truncated Mid-Stream')
                            : t('Submitted to Upstream Model')}
                        </div>
                        <div>
                          {t('Target Model')}:{' '}
                          <span className='font-mono'>
                            {selectedItem.actual_model ||
                              selectedItem.model_name ||
                              '-'}
                          </span>{' '}
                          · {t('Channel')}:{' '}
                          {selectedItem.channel_name ||
                            `#${selectedItem.channel_id || '-'}`}
                        </div>
                      </div>
                    </div>
                  )}

                  {/* 3-Step Visual Lineage Pipeline */}
                  <div className='grid gap-3 md:grid-cols-3'>
                    <div className='space-y-1.5 rounded-md border p-3 text-xs'>
                      <div className='flex items-center gap-1.5 font-semibold'>
                        <User className='size-3.5' aria-hidden='true' />
                        {t('1. Uploader & Department')}
                      </div>
                      <div>
                        {t('User')}:{' '}
                        <span className='font-medium'>
                          {selectedItem.username || `#${selectedItem.user_id}`}
                        </span>
                      </div>
                      <div className='flex items-center gap-1'>
                        <Building2 className='size-3' aria-hidden='true' />
                        <span>{t('Department')}:</span>
                        <span className='font-medium'>
                          {selectedItem.audit_department || '-'}
                        </span>
                      </div>
                      <div>
                        {t('Group')}: {selectedItem.group_name || '-'}
                      </div>
                      <div>
                        {t('Token')}:{' '}
                        {selectedItem.token_name || `#${selectedItem.token_id}`}
                      </div>
                      <div>
                        {t('Client IP')}:{' '}
                        <span className='font-mono'>
                          {selectedItem.client_ip || '-'}
                        </span>
                      </div>
                      <div>
                        {t('Upload Time')}:{' '}
                        {dayjs
                          .unix(selectedItem.created_at)
                          .format('YYYY-MM-DD HH:mm:ss')}
                      </div>
                    </div>

                    <div className='space-y-1.5 rounded-md border p-3 text-xs'>
                      <div className='flex items-center gap-1.5 font-semibold'>
                        <ShieldCheck className='size-3.5' aria-hidden='true' />
                        {t('2. Audit Policy & Detection')}
                      </div>
                      <div>
                        {t('Policy')}:{' '}
                        <span className='font-medium'>
                          {selectedItem.policy_name ||
                            (selectedItem.policy_id > 0
                              ? `#${selectedItem.policy_id}`
                              : '-')}
                        </span>
                      </div>
                      <div className='flex flex-wrap items-center gap-1'>
                        <span>{t('Decision')}:</span>
                        <StatusBadge
                          variant={decisionVariant(selectedItem.sync_decision)}
                          label={translateOption(
                            t,
                            DECISION_LABELS,
                            selectedItem.sync_decision
                          )}
                        />
                      </div>
                      <div className='flex flex-wrap items-center gap-1'>
                        <span>{t('Risk')}:</span>
                        <StatusBadge
                          variant={riskVariant(selectedItem.risk_level)}
                          label={translateOption(
                            t,
                            RISK_LEVEL_LABELS,
                            selectedItem.risk_level || 'none'
                          )}
                        />
                      </div>
                      <div>
                        {t('Categories')}: {selectedItem.hit_categories || '-'}
                      </div>
                      <div>
                        {t('Storage')}:{' '}
                        {selectedItem.storage_backend || 'db'} (
                        {selectedItem.encrypted
                          ? `AES-256-GCM v${selectedItem.key_version || 1}`
                          : t('Summary Only')}
                        )
                      </div>
                    </div>

                    <div className='space-y-1.5 rounded-md border p-3 text-xs'>
                      <div className='flex items-center gap-1.5 font-semibold'>
                        <ArrowRight className='size-3.5' aria-hidden='true' />
                        {t('3. Routing & Destination')}
                      </div>
                      <div>
                        {t('Requested Model')}:{' '}
                        <span className='font-mono'>
                          {selectedItem.model_name || '-'}
                        </span>
                      </div>
                      <div>
                        {t('Actual Model')}:{' '}
                        <span className='font-mono'>
                          {selectedItem.submitted_upstream
                            ? selectedItem.actual_model ||
                              selectedItem.model_name ||
                              '-'
                            : t('Not Submitted (Blocked)')}
                        </span>
                      </div>
                      <div>
                        {t('Attempted Channels')}:{' '}
                        {selectedItem.attempted_channels || '-'}
                      </div>
                      <div>
                        {t('Final Channel')}:{' '}
                        {selectedItem.submitted_upstream
                          ? selectedItem.channel_name ||
                            `#${selectedItem.channel_id || '-'}`
                          : '-'}
                      </div>
                      <div>
                        {t('Tokens')}:{' '}
                        {formatNumber(selectedItem.prompt_tokens, locale)} /{' '}
                        {formatNumber(selectedItem.completion_tokens, locale)}
                      </div>
                      <div>
                        {t('Latency')}:{' '}
                        {formatNumber(selectedItem.latency_ms, locale)} ms
                      </div>
                    </div>
                  </div>

                  {selectedItem.hit_rules_json &&
                    selectedItem.hit_rules_json !== '[]' && (
                      <div className='space-y-1'>
                        <div className='text-xs font-medium'>
                          {t('Matched Rules')}
                        </div>
                        <pre className='bg-muted/30 max-h-32 overflow-auto rounded border p-2 font-mono text-xs'>
                          {formatHitRules(selectedItem.hit_rules_json)}
                        </pre>
                      </div>
                    )}
                </CardContent>
              </Card>

              {/* Online Preview & Download Card */}
              <Card>
                <CardHeader>
                  <CardTitle className='text-base'>
                    {t('Online Preview & Download')}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      'Decrypt stored media, documents, audio, video, or text snapshots for compliance verification.'
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {selectedItem.kind === 'artifact' ? (
                    <ArtifactOnlinePreview
                      item={selectedItem}
                      canReadPayload={props.canReadPayload}
                    />
                  ) : (
                    <TextPayloadPreview
                      item={selectedItem}
                      canReadPayload={props.canReadPayload}
                    />
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
