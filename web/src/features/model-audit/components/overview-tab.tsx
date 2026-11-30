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
import { VChart } from '@visactor/react-vchart'
import {
  AlertTriangle,
  Download,
  FileText,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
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
import { NodeSyncIndicator } from '@/features/system-info/components/node-sync-indicator'
import { toIntlLocale } from '@/i18n/languages'
import { formatBytes, formatNumber } from '@/lib/format'
import { handleServerError } from '@/lib/handle-server-error'
import { useChartTheme } from '@/lib/use-chart-theme'
import { VCHART_OPTION } from '@/lib/vchart'

import {
  applyModelAuditPreset,
  exportModelAuditReport,
  getModelAuditOverview,
  listModelAuditPresets,
  MODEL_AUDIT_QUERY_KEYS,
} from '../api'
import {
  CAPTURE_MODE_LABELS,
  DECISION_LABELS,
  HOURS_LABELS,
  RISK_LEVEL_LABELS,
  translateOption,
} from '../labels'
import type { BreakdownItem, HeatmapCell, SankeyLink } from '../types'

interface OverviewTabProps {
  canWrite: boolean
  canManageAlerts: boolean
  onDrillDownUser?: (userId: number) => void
}

function buildBarSpec(
  items: BreakdownItem[],
  seriesTitle: string,
  color: string
) {
  return {
    type: 'bar',
    data: [{ values: items }],
    xField: 'name',
    yField: 'count',
    seriesField: 'name',
    bar: {
      style: {
        cornerRadius: [4, 4, 0, 0],
      },
    },
    color: [color, '#0d9488', '#f59e0b', '#ef4444', '#6366f1'],
    axes: [
      { orient: 'bottom', label: { autoRotate: true } },
      { orient: 'left', min: 0 },
    ],
    title: {
      visible: false,
      text: seriesTitle,
    },
  }
}

function buildSankeySpec(links: SankeyLink[]) {
  const nodeNames = new Set<string>()
  for (const l of links) {
    nodeNames.add(l.source)
    nodeNames.add(l.target)
  }
  const nodes = [...nodeNames].map((name) => ({ name }))
  return {
    type: 'sankey',
    data: [{ values: [{ nodes, links }] }],
    categoryField: 'name',
    valueField: 'value',
    sourceField: 'source',
    targetField: 'target',
    nodeAlign: 'justify',
    label: { visible: true, style: { fontSize: 11 } },
  }
}

function buildHeatmapSpec(cells: HeatmapCell[]) {
  return {
    type: 'heatmap',
    data: [{ values: cells }],
    xField: 'hour',
    yField: 'risk_level',
    valueField: 'count',
    cell: {
      style: {
        shape: 'rect',
      },
    },
    color: {
      type: 'linear',
      range: ['#e2e8f0', '#f59e0b', '#ef4444', '#991b1b'],
    },
    axes: [
      { orient: 'bottom', type: 'band', label: { autoRotate: true } },
      { orient: 'left', type: 'band' },
    ],
  }
}

export function OverviewTab(props: OverviewTabProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const queryClient = useQueryClient()
  const { resolvedTheme, themeReady } = useChartTheme()
  const [hours, setHours] = useState(24)

  const overviewQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.overview(hours),
    queryFn: () => getModelAuditOverview(hours),
  })
  const presetsQuery = useQuery({
    queryKey: MODEL_AUDIT_QUERY_KEYS.presets,
    queryFn: listModelAuditPresets,
  })

  const applyPresetMutation = useMutation({
    mutationFn: applyModelAuditPreset,
    onSuccess: (policy) => {
      toast.success(t('Preset applied: {{name}}', { name: policy.name }))
      void queryClient.invalidateQueries({ queryKey: ['model-audit'] })
    },
    onError: (err) => handleServerError(err),
  })

  const exportMutation = useMutation({
    mutationFn: (format: 'html' | 'pdf') =>
      exportModelAuditReport(hours, format),
    onSuccess: (blob, format) => {
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `model-audit-report-${hours}h.${format}`
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      toast.success(t('Compliance report exported'))
    },
    onError: (err) => handleServerError(err),
  })

  if (overviewQuery.isLoading) {
    return <LoadingState />
  }
  if (overviewQuery.isError) {
    return (
      <ErrorState
        description={t('Failed to load model audit overview')}
        onRetry={() => void overviewQuery.refetch()}
      />
    )
  }

  const data = overviewQuery.data
  const ov = data?.overview
  const queue = data?.queue
  const health = data?.health
  const byDecision = (data?.breakdown?.by_decision ?? []).map((item) => ({
    ...item,
    name: translateOption(t, DECISION_LABELS, item.name, item.name),
  }))
  const byRisk = (data?.breakdown?.by_risk ?? []).map((item) => ({
    ...item,
    name: translateOption(t, RISK_LEVEL_LABELS, item.name, item.name),
  }))
  const sankeyLinks = (data?.breakdown?.flow_sankey ?? []).map((link) => ({
    ...link,
    target: link.target.startsWith('decision:')
      ? `decision:${translateOption(t, DECISION_LABELS, link.target.slice(9), link.target.slice(9))}`
      : link.target,
  }))
  const heatmapCells = (data?.breakdown?.hourly_risk_heatmap ?? []).map(
    (cell) => ({
      ...cell,
      risk_level: translateOption(
        t,
        RISK_LEVEL_LABELS,
        cell.risk_level,
        cell.risk_level
      ),
    })
  )
  const topSubjects = data?.breakdown?.top_risk_subjects ?? []
  const presets = presetsQuery.data ?? []
  const hasDegradation =
    !!health?.metrics.remote_degraded ||
    !!health?.disk_watermark_warn ||
    (queue?.dropped ?? 0) > 0

  return (
    <div className='space-y-6'>
      {hasDegradation && (
        <Alert variant='destructive'>
          <AlertTriangle className='size-4' aria-hidden='true' />
          <AlertTitle>{t('Model Audit Degraded Warning')}</AlertTitle>
          <AlertDescription className='flex flex-wrap gap-3 text-xs'>
            {health?.metrics.remote_degraded && (
              <span>
                {t('Remote moderation error')}:{' '}
                {health.metrics.remote_last_error || t('Unavailable')}
              </span>
            )}
            {health?.disk_watermark_warn && (
              <span>
                {t('Artifact disk watermark reached')}:{' '}
                {Math.round((health.disk_usage_ratio ?? 0) * 100)}%
              </span>
            )}
            {(queue?.dropped ?? 0) > 0 && (
              <span>
                {t('Async queue dropped events')}:{' '}
                {formatNumber(queue?.dropped ?? 0, locale)}
              </span>
            )}
          </AlertDescription>
        </Alert>
      )}

      {/* Health & Action Bar */}
      <div className='bg-card flex flex-wrap items-center justify-between gap-3 rounded-lg border p-4'>
        <div className='flex flex-wrap items-center gap-3 text-sm'>
          <Badge variant='outline' className='gap-1.5'>
            <ShieldCheck
              className='size-3.5 text-emerald-600'
              aria-hidden='true'
            />
            {t('Engine Active')}
          </Badge>
          {health && (
            <span className='text-muted-foreground'>
              {t('Sync P95')}:{' '}
              <strong className='text-foreground'>
                {formatNumber(
                  Math.round(health.metrics.sync_p95_ms * 100) / 100,
                  locale
                )}{' '}
                ms
              </strong>
            </span>
          )}
          <span className='text-muted-foreground'>
            {t('Async Queue')}:{' '}
            <strong className='text-foreground'>
              {formatNumber(queue?.pending ?? 0, locale)} /{' '}
              {formatNumber(queue?.capacity ?? 0, locale)}
            </strong>
          </span>
          <span className='text-muted-foreground'>
            {t('Written')}:{' '}
            <strong className='text-foreground'>
              {formatNumber(queue?.written ?? 0, locale)}
            </strong>
          </span>
          <span className='text-muted-foreground'>
            {t('Dropped')}:{' '}
            <strong className='text-foreground'>
              {formatNumber(queue?.dropped ?? 0, locale)}
            </strong>
          </span>
          {health && (
            <span className='text-muted-foreground'>
              {t('Artifact Storage')}:{' '}
              <strong className='text-foreground'>
                {health.storage_backend}
                {health.disk_max_bytes > 0
                  ? ` (${formatBytes(health.disk_used_bytes, locale)} / ${formatBytes(health.disk_max_bytes, locale)})`
                  : ''}
              </strong>
            </span>
          )}
          <NodeSyncIndicator topics={['model_audit']} />
        </div>

        <div className='flex flex-wrap items-center gap-2'>
          <Select
            value={String(hours)}
            onValueChange={(val) => setHours(Number(val) || 24)}
          >
            <SelectTrigger className='w-36' aria-label={t('Time window')}>
              <SelectValue>
                {translateOption(
                  t,
                  HOURS_LABELS,
                  String(hours),
                  t('Last 24 hours')
                )}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='24'>{t('Last 24 hours')}</SelectItem>
              <SelectItem value='168'>{t('Last 7 days')}</SelectItem>
              <SelectItem value='720'>{t('Last 30 days')}</SelectItem>
            </SelectContent>
          </Select>

          {props.canManageAlerts && (
            <>
              <Button
                variant='outline'
                size='sm'
                onClick={() => exportMutation.mutate('html')}
                disabled={exportMutation.isPending}
              >
                <Download className='mr-1.5 size-4' aria-hidden='true' />
                {t('Export Report')}
              </Button>
              <Button
                variant='outline'
                size='sm'
                onClick={() => exportMutation.mutate('pdf')}
                disabled={exportMutation.isPending}
              >
                <FileText className='mr-1.5 size-4' aria-hidden='true' />
                {t('Export PDF')}
              </Button>
            </>
          )}
        </div>
      </div>

      {/* KPI Cards */}
      <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-5'>
        <Card>
          <CardHeader className='pb-2'>
            <CardDescription>{t('Total Audited Events')}</CardDescription>
            <CardTitle className='text-2xl'>
              {formatNumber(ov?.total_events ?? 0, locale)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className='pb-2'>
            <CardDescription>{t('Blocked / Truncated')}</CardDescription>
            <CardTitle className='text-destructive text-2xl'>
              {formatNumber(ov?.blocked_count ?? 0, locale)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className='pb-2'>
            <CardDescription>{t('PII / Content Redacted')}</CardDescription>
            <CardTitle className='text-2xl text-amber-600 dark:text-amber-400'>
              {formatNumber(ov?.redacted_count ?? 0, locale)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className='pb-2'>
            <CardDescription>{t('Open Alerts')}</CardDescription>
            <CardTitle className='text-2xl'>
              {formatNumber(ov?.open_alerts ?? 0, locale)}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className='pb-2'>
            <CardDescription>{t('Avg Latency (ms)')}</CardDescription>
            <CardTitle className='text-2xl'>
              {formatNumber(ov?.avg_latency_ms ?? 0, locale)}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Charts */}
      <div className='grid gap-4 lg:grid-cols-2'>
        <Card>
          <CardHeader>
            <CardTitle className='text-base'>
              {t('Decisions Breakdown')}
            </CardTitle>
          </CardHeader>
          <CardContent className='h-64'>
            {byDecision.length === 0 ? (
              <EmptyState title={t('No audit events in selected window')} />
            ) : (
              themeReady && (
                <VChart
                  spec={buildBarSpec(byDecision, t('Decisions'), '#2563eb')}
                  options={{ ...VCHART_OPTION, theme: resolvedTheme }}
                />
              )
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className='text-base'>
              {t('Risk Level Breakdown')}
            </CardTitle>
          </CardHeader>
          <CardContent className='h-64'>
            {byRisk.length === 0 ? (
              <EmptyState title={t('No risk data in selected window')} />
            ) : (
              themeReady && (
                <VChart
                  spec={buildBarSpec(byRisk, t('Risk Level'), '#0d9488')}
                  options={{ ...VCHART_OPTION, theme: resolvedTheme }}
                />
              )
            )}
          </CardContent>
        </Card>
      </div>

      {/* Advanced Analytics: Sankey Flow & 24h Heatmap */}
      <div className='grid gap-4 lg:grid-cols-2'>
        <Card>
          <CardHeader>
            <CardTitle className='text-base'>
              {t('Traffic & Decision Flow (Sankey)')}
            </CardTitle>
          </CardHeader>
          <CardContent className='h-72'>
            {sankeyLinks.length === 0 ? (
              <EmptyState title={t('No flow data in selected window')} />
            ) : (
              themeReady && (
                <VChart
                  spec={buildSankeySpec(sankeyLinks)}
                  options={{ ...VCHART_OPTION, theme: resolvedTheme }}
                />
              )
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className='text-base'>
              {t('24h Risk Level Heatmap')}
            </CardTitle>
          </CardHeader>
          <CardContent className='h-72'>
            {heatmapCells.length === 0 ? (
              <EmptyState title={t('No heatmap data in selected window')} />
            ) : (
              themeReady && (
                <VChart
                  spec={buildHeatmapSpec(heatmapCells)}
                  options={{ ...VCHART_OPTION, theme: resolvedTheme }}
                />
              )
            )}
          </CardContent>
        </Card>
      </div>

      {/* Top Risk Users / Tokens */}
      <Card>
        <CardHeader>
          <CardTitle className='text-base'>
            {t('Top Risk Users & Tokens')}
          </CardTitle>
          <CardDescription>
            {t('Click a subject row to inspect its filtered audit events.')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {topSubjects.length === 0 ? (
            <EmptyState title={t('No risky subjects in selected window')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('User')}</TableHead>
                  <TableHead>{t('Token ID')}</TableHead>
                  <TableHead>{t('Risk Events')}</TableHead>
                  <TableHead>{t('Blocked Count')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {topSubjects.map((subj) => (
                  <TableRow
                    key={`${subj.user_id}-${subj.token_id}`}
                    className='cursor-pointer hover:bg-muted/50'
                    onClick={() => props.onDrillDownUser?.(subj.user_id)}
                  >
                    <TableCell className='font-medium'>
                      {subj.username || `#${subj.user_id}`}
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      #{subj.token_id}
                    </TableCell>
                    <TableCell>{formatNumber(subj.risk_events, locale)}</TableCell>
                    <TableCell className='text-destructive'>
                      {formatNumber(subj.blocked_count, locale)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Compliance Baseline Presets */}
      <Card>
        <CardHeader>
          <CardTitle className='flex items-center gap-2 text-base'>
            <Sparkles className='size-4' aria-hidden='true' />
            {t('Compliance Baseline Presets')}
          </CardTitle>
          <CardDescription>
            {t(
              'Apply pre-configured compliance guardrails and wordlists with one click.'
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className='grid gap-4 md:grid-cols-3'>
            {presets.map((preset) => (
              <div
                key={preset.key}
                className='flex flex-col justify-between gap-3 rounded-lg border p-4'
              >
                <div className='space-y-1.5'>
                  <div className='flex items-center justify-between gap-2'>
                    <h4 className='font-medium'>{t(preset.name)}</h4>
                    <Badge variant='secondary'>
                      {translateOption(
                        t,
                        CAPTURE_MODE_LABELS,
                        preset.capture_mode
                      )}
                    </Badge>
                  </div>
                  <p className='text-muted-foreground text-xs'>
                    {t(preset.description)}
                  </p>
                </div>
                {props.canWrite && (
                  <Button
                    size='sm'
                    variant='outline'
                    onClick={() => applyPresetMutation.mutate(preset.key)}
                    disabled={applyPresetMutation.isPending}
                  >
                    {t('Apply Preset')}
                  </Button>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
