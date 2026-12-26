// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ChartShell,
  ErrorState,
  Field,
  LoadingState,
  Select,
  Sparkline,
  Table,
  type Column,
} from '../components'
import {
  useExplorerComparison,
  useExplorerQuery,
  useExplorerSchema,
  type ExplorerComparisonExecutionReceipt,
  type ExplorerComparisonRow,
  type ExplorerExecutionReceipt,
  type ExplorerQuery,
  type ExplorerSchema,
  type ExplorerSource,
  type ExplorerTemplate,
  type ExplorerVisualization,
} from '../api/explorer'
import { Page } from './RoutePage'
// Direct import (not the components barrel): uplot must ride only in lazy
// route chunks so the app-shell entry stays inside its bundle budget.
import { TimeSeries } from '../components/TimeSeries'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { useTime } from '../time/useTime'
import { fromZonedInput, toZonedInput } from '../time/zonedInput'
import { measureName, measureText } from './explorerValues'
import { SavedViews } from './listControls'
import { ExplainView } from './ExplainView'
import { EntityCurrentPivot } from './EntityCurrentPivot'
import { csvFileName, downloadCSV, tableCSV } from '../viz/pathCsv'
import { observedIPs } from './entityObservedIPs'
import { NativeFlowPage } from './NativeFlowPage'
import { pivotHref } from './pivotContext'
import styles from './explorer.module.css'

const SOURCE_OPTIONS: { value: ExplorerSource; label: string }[] = [
  { value: 'flow', label: 'Flow' },
  { value: 'changes', label: 'Changes / BGP' },
  { value: 'path', label: 'Synthetic path' },
  { value: 'topology', label: 'Topology / eBPF' },
  { value: 'endpoints', label: 'Endpoints' },
  { value: 'tls', label: 'TLS certificates' },
  { value: 'cost', label: 'Network cost' },
  { value: 'slo', label: 'SLOs' },
]

/** Times that move with the clock. A view saved with one shows the latest again. */
const RANGES = { '15m': 15, '1h': 60, '6h': 360, '24h': 1_440, '7d': 10_080 } as const
type Range = keyof typeof RANGES
const RANGE_LABELS: Record<Range, string> = {
  '15m': 'Last 15 minutes',
  '1h': 'Last hour',
  '6h': 'Last 6 hours',
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
}
const isRange = (value: string | null | undefined): value is Range =>
  value != null && value in RANGES

function rangeNow(range: Range = '1h') {
  const to = new Date()
  const from = new Date(to.getTime() - RANGES[range] * 60 * 1000)
  return { from: from.toISOString(), to: to.toISOString() }
}

interface ComparisonWindow {
  from: string
  to: string
}

function precedingWindow(query: ExplorerQuery): ComparisonWindow {
  const from = new Date(query.from).getTime()
  const to = new Date(query.to).getTime()
  const duration = Math.max(1, to - from)
  return {
    from: new Date(from - duration).toISOString(),
    to: new Date(from).toISOString(),
  }
}

function fromTemplate(template: ExplorerTemplate, range = rangeNow()): ExplorerQuery {
  return {
    template: template.id,
    question: template.question,
    source: template.source,
    from: range.from,
    to: range.to,
    dimensions: template.dimensions,
    filters: {},
    groupings: template.groupings,
    measures: template.measures,
    visualization: template.visualization,
    limit: 100,
  }
}

function csv(value: string) {
  return Array.from(
    new Set(
      value
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  )
}

function GrammarListField({
  label,
  value,
  onChange,
  locationKey,
  allowed = [],
}: {
  label: string
  /** What the source has, to be read beside the field. */
  allowed?: string[]
  value: string[]
  onChange: (value: string[]) => void
  locationKey: string | undefined
}) {
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState('')
  useEffect(() => setEditing(false), [locationKey])
  return (
    <Field
      label={label}
      hint={allowed.length > 0 ? allowed.join(', ') : undefined}
      value={editing ? draft : value.join(', ')}
      onFocus={() => {
        setDraft(value.join(', '))
        setEditing(true)
      }}
      onBlur={() => setEditing(false)}
      onChange={(event) => {
        setEditing(true)
        setDraft(event.target.value)
        onChange(csv(event.target.value))
      }}
    />
  )
}

function absoluteTime(value: string) {
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toISOString() : new Date().toISOString()
}

function grammarQuestion(query: ExplorerQuery) {
  const measure = query.measures.join(' and ') || 'records'
  const grouping = query.groupings.length ? ` by ${query.groupings.join(' and ')}` : ''
  return `Show ${measure}${grouping} from ${query.source}`
}

function preview(query: ExplorerQuery) {
  const filters = Object.entries(query.filters)
    .map(([key, value]) => `${key}=${value}`)
    .sort()
  return [
    `FROM ${query.source}`,
    `TIME ${query.from} .. ${query.to}`,
    filters.length ? `WHERE ${filters.join(', ')}` : '',
    query.groupings.length ? `GROUP BY ${query.groupings.join(', ')}` : '',
    query.measures.length ? `MEASURE ${query.measures.join(', ')}` : '',
    `VIEW ${query.visualization}`,
  ]
    .filter(Boolean)
    .join(' | ')
}

function stableHref(
  query: ExplorerQuery,
  comparison: ComparisonWindow | null,
  range: Range | '' = '',
) {
  const params = new URLSearchParams()
  if (query.template) params.set('template', query.template)
  params.set('source', query.source)
  params.set('dimensions', query.dimensions.join(','))
  params.set('groupings', query.groupings.join(','))
  params.set('measures', query.measures.join(','))
  params.set('visualization', query.visualization)
  params.set('limit', String(query.limit))
  params.set('from', query.from)
  params.set('to', query.to)
  // The bounds are what was asked. The range only says that they were the latest.
  if (range) params.set('range', range)
  for (const [key, value] of Object.entries(query.filters))
    params.append('filter', `${key}:${value}`)
  if (comparison) {
    params.set('compare', '1')
    params.set('previous_from', comparison.from)
    params.set('previous_to', comparison.to)
  }
  params.set('run', '1')
  return `/explore?${params.toString()}`
}

// Decode only query grammar. Authentication/router context is deliberately not
// part of a portable link and never supplies the API's tenant boundary.
function explorerLocation(params: URLSearchParams, schema: ExplorerSchema | undefined) {
  if (!schema?.templates.length) return null
  const template =
    schema.templates.find((item) => item.id === params.get('template')) ?? schema.templates[0]
  const from = params.get('from')
  const to = params.get('to')
  const next = fromTemplate(
    template,
    from && to ? { from: absoluteTime(from), to: absoluteTime(to) } : rangeNow(),
  )
  next.source =
    SOURCE_OPTIONS.find((option) => option.value === params.get('source'))?.value ?? next.source
  for (const key of ['dimensions', 'groupings', 'measures'] as const) {
    if (params.has(key)) next[key] = csv(params.get(key) ?? '')
  }
  const visualization = params.get('visualization') as ExplorerVisualization | null
  if (visualization && schema.visualizations.includes(visualization))
    next.visualization = visualization
  const limit = Number(params.get('limit'))
  if (Number.isInteger(limit) && limit >= 1 && limit <= schema.max_rows) next.limit = limit
  if (params.has('source') && !params.get('template')) next.template = undefined
  if (params.has('source') && !next.template) next.question = grammarQuestion(next)
  for (const encoded of params.getAll('filter')) {
    const split = encoded.indexOf(':')
    const key = encoded.slice(0, split)
    if (split > 0 && !key.toLowerCase().startsWith('tenant'))
      next.filters[key] = encoded.slice(split + 1)
  }
  let comparison: ComparisonWindow | null = null
  if (params.get('compare') === '1') {
    const previousFrom = params.get('previous_from')
    const previousTo = params.get('previous_to')
    comparison =
      previousFrom && previousTo
        ? { from: absoluteTime(previousFrom), to: absoluteTime(previousTo) }
        : precedingWindow(next)
  }
  const asked = params.get('range')
  const range: Range | '' = isRange(asked) ? asked : from && to ? '' : '1h'
  return {
    query: next,
    comparison,
    range,
    execute: params.get('run') === '1',
    href: stableHref(next, comparison, range),
  }
}

function savedState(
  query: ExplorerQuery,
  comparison: ComparisonWindow | null,
  range: Range | '',
): Record<string, string> {
  const firstFilter = Object.entries(query.filters)[0]
  return {
    template: query.template ?? '',
    source: query.source,
    ...(range && !comparison ? { range } : { from: query.from, to: query.to }),
    dimensions: query.dimensions.join(','),
    groupings: query.groupings.join(','),
    measures: query.measures.join(','),
    visualization: query.visualization,
    filter_key: firstFilter?.[0] ?? '',
    filter_value: firstFilter?.[1] ?? '',
    // The two previous bounds encode comparison mode without a redundant 13th
    // field; inventory saved views deliberately allow at most 12 fields.
    previous_from: comparison?.from ?? '',
    previous_to: comparison?.to ?? '',
  }
}

function displayValue(value: unknown) {
  if (value == null) return '—'
  if (typeof value === 'number') return new Intl.NumberFormat().format(value)
  if (typeof value === 'object') return JSON.stringify(value)
  if (typeof value === 'string') return value
  if (typeof value === 'boolean' || typeof value === 'bigint') return `${value}`
  return '—'
}

/** The rows as bars, longest first, each with its value and what it stands for. */
function RankBars({
  rows,
  groupings,
  measure,
  locale,
}: {
  rows: Record<string, unknown>[]
  groupings: string[]
  measure: string
  locale: string
}) {
  const bars = rows
    .map((row) => ({
      label: groupings.map((key) => displayValue(row[key])).join(' · '),
      value: typeof row[measure] === 'number' ? row[measure] : 0,
    }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 12)
  const most = Math.max(...bars.map((bar) => Math.abs(bar.value)), Number.MIN_VALUE)
  return (
    <ol
      className={styles.rankBars}
      aria-label={`The ${bars.length} highest by ${measureName(measure, measure)}`}
    >
      {bars.map((bar, index) => (
        <li key={`${bar.label}:${index}`}>
          <span className={styles.barLabel}>{bar.label}</span>
          <span className={styles.barTrack} aria-hidden="true">
            <span
              className={styles.currentBar}
              style={{ width: `${(Math.abs(bar.value) / most) * 100}%` }}
            />
          </span>
          <strong className={styles.barValue}>{measureText(measure, bar.value, locale)}</strong>
        </li>
      ))}
    </ol>
  )
}

function chartValues(rows: Record<string, unknown>[], measures: string[]) {
  const key = measures[0]
  if (!key) return rows.length ? rows.map(() => 1) : [0]
  const values = rows
    .map((row) => row[key])
    .filter((value): value is number => typeof value === 'number')
  return values.length ? values : [0]
}

/** The chart that suits the answer, or none when only the table does: rows with
 * neither a group nor an order say nothing as a line. */
function ResultChart({
  query,
  rows,
  columns,
  locale,
}: {
  query: ExplorerQuery
  rows: Record<string, unknown>[]
  columns: { key: string }[]
  locale: string
}) {
  const measure = query.measures[0]
  if (!measure || query.visualization === 'table') return null
  const name = measureName(measure, measure.replace(/_/g, ' '))
  if (query.visualization !== 'line' && query.visualization !== 'timeline') {
    return query.groupings.length > 0 ? (
      <ChartShell title={`The highest by ${name.toLowerCase()}`}>
        <RankBars rows={rows} groupings={query.groupings} measure={measure} locale={locale} />
      </ChartShell>
    ) : null
  }
  const timed = timeSeriesFromRows(rows, columns, query.measures)
  return (
    <ChartShell title={timed ? `${name} over time` : `${name}, in the order of the table`}>
      {timed ? (
        <TimeSeries
          label={`${name} over time`}
          timestamps={timed.timestamps}
          series={[{ label: name, values: timed.values }]}
        />
      ) : (
        <Sparkline
          data={chartValues(rows, query.measures)}
          label={`${name}, in the order of the table`}
        />
      )}
    </ChartShell>
  )
}

/** Both periods side by side, a row for each group and measure. */
function downloadComparison({
  groupings,
  rows,
}: {
  groupings: string[]
  rows: ExplorerComparisonRow[]
}) {
  const columns = ['measure', 'current_value', 'previous_value', 'delta', 'percent_change']
  downloadCSV(
    csvFileName('explorer', 'comparison'),
    tableCSV(
      [...groupings, ...columns, 'state'],
      rows.map((row) => ({ ...row, ...row.group, state: row.delta_state })),
    ),
  )
}

function comparisonValue(value: number | null) {
  if (value == null) return '—'
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 3 }).format(value)
}

function comparisonStateLabel(state: ExplorerComparisonRow['delta_state']) {
  switch (state) {
    case 'zero_baseline':
      return 'Zero baseline'
    case 'missing_current':
      return 'Missing current'
    case 'missing_previous':
      return 'Missing previous'
    default:
      return 'Comparable'
  }
}

function receiptList(values: string[]) {
  return values.length ? values.join(', ') : 'None'
}

function ExecutionReceiptFacts({ receipt }: { receipt: ExplorerExecutionReceipt }) {
  return (
    <dl className={styles.executionFacts}>
      <div>
        <dt>Recipe / source</dt>
        <dd>
          {receipt.recipe} / {receipt.source}
        </dd>
      </div>
      <div>
        <dt>Tenant boundary</dt>
        <dd>{receipt.tenant_scoped ? 'Authenticated tenant enforced' : 'Unavailable'}</dd>
      </div>
      <div>
        <dt>Time bound</dt>
        <dd>
          <time dateTime={receipt.bounds.from}>{receipt.bounds.from}</time> →{' '}
          <time dateTime={receipt.bounds.to}>{receipt.bounds.to}</time>
        </dd>
      </div>
      <div>
        <dt>Row budget</dt>
        <dd>
          {receipt.returned_rows} returned / {receipt.bounds.row_limit} maximum from{' '}
          {receipt.source_rows} authorized source rows
        </dd>
      </div>
      <div>
        <dt>Dimensions</dt>
        <dd>{receiptList(receipt.projection.dimensions)}</dd>
      </div>
      <div>
        <dt>Groupings</dt>
        <dd>{receiptList(receipt.projection.groupings)}</dd>
      </div>
      <div>
        <dt>Measures</dt>
        <dd>{receiptList(receipt.projection.measures)}</dd>
      </div>
      <div>
        <dt>Filter keys</dt>
        <dd>{receiptList(receipt.filter_keys)}</dd>
      </div>
      <div>
        <dt>Truncation</dt>
        <dd>{receipt.truncation_reason}</dd>
      </div>
      <div>
        <dt>Timing</dt>
        <dd>
          source {receipt.timings.source_ms} ms · shaping {receipt.timings.shaping_ms} ms · total{' '}
          {receipt.timings.total_ms} ms
        </dd>
      </div>
    </dl>
  )
}

function ExecutionReceipt({
  receipt,
  label = 'Query',
}: {
  receipt: ExplorerExecutionReceipt
  label?: string
}) {
  return (
    <details className={styles.executionReceipt}>
      <summary>{label} execution receipt</summary>
      <p>
        <code>{receipt.contract_version}</code> is a sanitized logical plan. It never contains SQL,
        a physical database plan, tenant identity, or filter values.
      </p>
      <ExecutionReceiptFacts receipt={receipt} />
    </details>
  )
}

function ComparisonExecutionReceipt({ receipt }: { receipt: ExplorerComparisonExecutionReceipt }) {
  return (
    <details className={styles.executionReceipt}>
      <summary>Comparison execution receipt</summary>
      <p>
        <code>{receipt.contract_version}</code> applies one authenticated tenant boundary to both
        windows. Total elapsed time: {receipt.total_ms} ms.
      </p>
      <section aria-labelledby="explorer-current-execution">
        <h3 id="explorer-current-execution">Current window</h3>
        <ExecutionReceiptFacts receipt={receipt.current} />
      </section>
      <section aria-labelledby="explorer-previous-execution">
        <h3 id="explorer-previous-execution">Previous window</h3>
        <ExecutionReceiptFacts receipt={receipt.previous} />
      </section>
      <section aria-labelledby="explorer-alignment-execution">
        <h3 id="explorer-alignment-execution">Alignment</h3>
        <p>
          {receipt.alignment.returned_rows} aligned rows / {receipt.alignment.row_limit} maximum ·{' '}
          {receipt.alignment.truncation_reason} · {receipt.alignment.elapsed_ms} ms
        </p>
      </section>
    </details>
  )
}

function ComparisonBars({ rows }: { rows: ExplorerComparisonRow[] }) {
  const plotted = rows
    .filter((row) => row.current_value !== null || row.previous_value !== null)
    .slice(0, 12)
  const maximum = Math.max(
    1,
    ...plotted.flatMap((row) => [
      Math.abs(row.current_value ?? 0),
      Math.abs(row.previous_value ?? 0),
    ]),
  )
  return (
    <div
      className={styles.comparisonBars}
      role="img"
      aria-label={`Current and previous values for ${plotted.length} aligned Explorer measure${plotted.length === 1 ? '' : 's'}`}
    >
      <div className={styles.comparisonLegend} aria-hidden="true">
        <span className={styles.currentSwatch} />
        <span>Current</span>
        <span className={styles.previousSwatch} />
        <span>Previous</span>
      </div>
      <ol>
        {plotted.map((row) => {
          const label = [...Object.values(row.group), row.measure].filter(Boolean).join(' · ')
          return (
            <li key={`${JSON.stringify(row.group)}:${row.measure}`}>
              <span className={styles.barLabel}>{label}</span>
              <span className={`${styles.barValue} ${styles.currentValue}`}>
                {comparisonValue(row.current_value)}
              </span>
              <span className={`${styles.barTrack} ${styles.currentTrack}`} aria-hidden="true">
                <span
                  className={styles.currentBar}
                  style={{ width: `${(Math.abs(row.current_value ?? 0) / maximum) * 100}%` }}
                />
              </span>
              <span className={`${styles.barValue} ${styles.previousValue}`}>
                {comparisonValue(row.previous_value)}
              </span>
              <span className={`${styles.barTrack} ${styles.previousTrack}`} aria-hidden="true">
                <span
                  className={styles.previousBar}
                  style={{ width: `${(Math.abs(row.previous_value ?? 0) / maximum) * 100}%` }}
                />
              </span>
            </li>
          )
        })}
      </ol>
    </div>
  )
}

const TIME_COLUMN = /(^|_)(occurred_at|observed_at|timestamp|time|ts|hour|bucket|date)($|_)/i

/** When the result carries a real time column, line/timeline visualizations
 * upgrade from the indexed Sparkline to the S11 TimeSeries; results without
 * one (hop-indexed lines, bars) honestly stay indexed. */
function timeSeriesFromRows(
  rows: Record<string, unknown>[],
  columns: { key: string }[],
  measures: string[],
): { timestamps: string[]; values: (number | null)[] } | null {
  const measure = measures[0]
  if (!measure || rows.length < 2) return null
  const timeKey = columns.find(
    (column) =>
      TIME_COLUMN.test(column.key) &&
      rows.every((row) => {
        const value = row[column.key]
        return typeof value === 'string' && Number.isFinite(Date.parse(value))
      }),
  )?.key
  if (!timeKey) return null
  const timestamps: string[] = []
  const values: (number | null)[] = []
  for (const row of rows) {
    timestamps.push(row[timeKey] as string)
    const value = row[measure]
    values.push(typeof value === 'number' ? value : null)
  }
  return { timestamps, values }
}

export function ExplorerPage() {
  const [params] = useSearchParams()
  return params.get('native_flow') === '1' || params.has('flow_view') ? (
    <NativeFlowPage />
  ) : (
    <LegacyExplorerPage />
  )
}

function LegacyExplorerPage() {
  const [params, setParams] = useSearchParams()
  const schema = useExplorerSchema()
  const run = useExplorerQuery()
  const comparisonRun = useExplorerComparison()
  const [query, setQuery] = useState<ExplorerQuery | null>(null)
  const [comparison, setComparison] = useState<ComparisonWindow | null>(null)
  const [range, setRange] = useState<Range | ''>('1h')
  const [filterKey, setFilterKey] = useState('')
  const { locale } = useI18n()
  const { timeZone, timeZoneLabel } = useTime()
  // Times are read and written in the zone that the rest of the page shows.
  const wallTime = (value: string) => toZonedInput(value, timeZone).slice(0, 16)
  const instant = (value: string) => absoluteTime(fromZonedInput(value, timeZone))
  const autoExecutedHref = useRef('')

  const location = useMemo(() => explorerLocation(params, schema.data), [params, schema.data])
  const { mutate: executeQuery, reset: resetQuery } = run
  const { mutate: executeComparison, reset: resetComparison } = comparisonRun

  useEffect(() => {
    if (!location) return
    setQuery(location.query)
    setComparison(location.comparison)
    setRange(location.range)
    setFilterKey(Object.keys(location.query.filters)[0] ?? location.query.dimensions[0] ?? '')
  }, [location])

  useEffect(() => {
    if (!location) return
    if (!location.execute) {
      autoExecutedHref.current = ''
      resetQuery()
      resetComparison()
      return
    }
    if (autoExecutedHref.current === location.href) return
    autoExecutedHref.current = location.href
    if (location.comparison) {
      resetQuery()
      executeComparison({
        query: location.query,
        previous_from: location.comparison.from,
        previous_to: location.comparison.to,
      })
    } else {
      resetComparison()
      executeQuery(location.query)
    }
  }, [location, executeQuery, executeComparison, resetQuery, resetComparison])

  const columns = useMemo<Column<Record<string, unknown>>[]>(
    () =>
      (run.data?.columns ?? []).map((column) => ({
        key: column.key,
        header: measureName(column.key, column.label),
        numeric: column.numeric,
        render: (row) => {
          const value = row[column.key]
          if (typeof value === 'number' && column.numeric)
            return <span title={String(value)}>{measureText(column.key, value, locale)}</span>
          if (typeof value === 'string' && TIME_COLUMN.test(column.key) && Date.parse(value))
            return <DateTime value={value} />
          return displayValue(value)
        },
      })),
    [run.data?.columns, locale],
  )
  const currentPivotIPs = useMemo(() => observedIPs(run.data?.rows ?? []), [run.data?.rows])
  const comparisonColumns = useMemo<Column<ExplorerComparisonRow>[]>(
    () => [
      ...(comparisonRun.data?.groupings ?? []).map((grouping) => ({
        key: grouping,
        header: grouping.replace(/_/g, ' '),
        render: (row: ExplorerComparisonRow) => row.group[grouping] || 'All rows',
      })),
      { key: 'measure', header: 'Measure', render: (row) => row.measure },
      {
        key: 'current',
        header: 'Current',
        numeric: true,
        render: (row) => comparisonValue(row.current_value),
      },
      {
        key: 'previous',
        header: 'Previous',
        numeric: true,
        render: (row) => comparisonValue(row.previous_value),
      },
      {
        key: 'delta',
        header: 'Absolute delta',
        numeric: true,
        render: (row) => comparisonValue(row.delta),
      },
      {
        key: 'percent',
        header: 'Percent change',
        numeric: true,
        render: (row) =>
          row.percent_change == null ? '—' : `${comparisonValue(row.percent_change)}%`,
      },
      {
        key: 'state',
        header: 'Delta state',
        render: (row) => comparisonStateLabel(row.delta_state),
      },
      { key: 'aggregation', header: 'Aggregation', render: (row) => row.aggregation },
    ],
    [comparisonRun.data?.groupings],
  )

  if (schema.isPending || !query) return <LoadingState label="Loading Explorer grammar…" />
  if (schema.isError) return <ErrorState description="The Explorer grammar is unavailable." />

  const applyTemplate = (template: ExplorerTemplate) => {
    const next = fromTemplate(template, { from: query.from, to: query.to })
    setQuery(next)
    setFilterKey(next.dimensions[0] ?? '')
  }
  const updateStructure = (patch: Partial<ExplorerQuery>) => {
    setQuery((current) => {
      if (!current) return current
      const next = { ...current, ...patch, template: undefined }
      return { ...next, question: grammarQuestion(next) }
    })
  }
  /** Each source has its own fields, so it starts with the query that is known to make sense for it. */
  const changeSource = (source: ExplorerSource) => {
    const start = schema.data.templates.find((item) => item.source === source)
    updateStructure({
      source,
      filters: {},
      ...(start && {
        dimensions: start.dimensions,
        groupings: start.groupings,
        measures: start.measures,
        visualization: start.visualization,
      }),
    })
    setFilterKey('')
  }
  const updateFilter = (key: string, value: string) => {
    setQuery((current) => {
      if (!current) return current
      const filters = { ...current.filters }
      for (const existing of Object.keys(filters)) delete filters[existing]
      if (key && value.trim()) filters[key] = value.trim()
      return { ...current, filters }
    })
  }
  // Open a view and show what it asks for at once, up to now if it moves with time.
  const applySaved = (filters: Record<string, string>) => {
    const moving = isRange(filters.range) ? filters.range : ''
    if (moving) filters = { ...filters, ...rangeNow(moving) }
    const template = schema.data.templates.find((item) => item.id === filters.template)
    const base = template ? fromTemplate(template) : query
    const key = filters.filter_key ?? ''
    setFilterKey(key)
    const next: ExplorerQuery = {
      ...base,
      template: filters.template || undefined,
      source:
        SOURCE_OPTIONS.find((option) => option.value === filters.source)?.value ?? base.source,
      from: filters.from ? absoluteTime(filters.from) : base.from,
      to: filters.to ? absoluteTime(filters.to) : base.to,
      dimensions: csv(filters.dimensions ?? base.dimensions.join(',')),
      groupings: csv(filters.groupings ?? ''),
      measures: csv(filters.measures ?? base.measures.join(',')),
      visualization: schema.data.visualizations.includes(
        filters.visualization as ExplorerVisualization,
      )
        ? (filters.visualization as ExplorerVisualization)
        : base.visualization,
      filters: key && filters.filter_value ? { [key]: filters.filter_value } : {},
    }
    const previous =
      filters.compare === '1' || (filters.previous_from && filters.previous_to)
        ? {
            from: filters.previous_from
              ? absoluteTime(filters.previous_from)
              : precedingWindow(next).from,
            to: filters.previous_to ? absoluteTime(filters.previous_to) : precedingWindow(next).to,
          }
        : null
    const href = stableHref(next, previous, moving)
    setParams(new URLSearchParams(href.slice(href.indexOf('?') + 1)))
  }
  const choose = (next: Range | '') => {
    setRange(next)
    if (next) setQuery({ ...query, ...rangeNow(next) })
  }
  const comparisonSources = schema.data.comparison_sources ?? []
  const sourceFields = schema.data.source_fields?.[query.source]
  const comparisonSupported = comparisonSources.includes(query.source)
  const link = stableHref(query, comparison, range)
  const activeEvidencePath = comparisonRun.data?.evidence_path ?? run.data?.evidence_path
  const evidenceLink = activeEvidencePath
    ? pivotHref(activeEvidencePath, {
        from: query.from,
        to: query.to,
        filters: query.filters,
        returnTo: link,
      })
    : undefined
  const suggestionValues =
    comparisonRun.data?.suggestions[filterKey] ?? run.data?.suggestions[filterKey] ?? []

  return (
    <Page
      title="Explorer"
      subtitle="Ask a question, see the exact query grammar, and keep every result tenant-scoped."
      actions={<Link to="/explore?native_flow=1">Open native flow explorer</Link>}
    >
      <Card data-explorer-workspace>
        <CardHeader
          title="Query builder"
          description="Start with a proven question, then inspect or refine its exact tenant-scoped grammar."
        />
        <CardBody>
          <section className={styles.recipeSection} aria-labelledby="explorer-recipes-title">
            <div className={styles.recipeHeading}>
              <h3 id="explorer-recipes-title">Canonical questions</h3>
              <p>Choose a recipe to populate the working query.</p>
            </div>
            <div
              className={styles.recipes}
              aria-label="Canonical Explorer questions"
              data-explorer-recipes
              role="group"
            >
              {schema.data.templates.map((template) => (
                <Button
                  key={template.id}
                  className={styles.recipe}
                  variant={query.template === template.id ? 'primary' : 'secondary'}
                  onClick={() => applyTemplate(template)}
                >
                  {template.question}
                </Button>
              ))}
            </div>
          </section>
          <form
            className={styles.builder}
            data-explorer-builder
            onSubmit={(event) => {
              event.preventDefault()
              // The latest means up to this click, not up to when the page opened.
              const asked = range && !comparison ? { ...query, ...rangeNow(range) } : query
              setQuery(asked)
              const href = stableHref(asked, comparison, range)
              autoExecutedHref.current = href
              setParams(new URLSearchParams(href.slice(href.indexOf('?') + 1)))
              if (comparison) {
                run.reset()
                comparisonRun.mutate({
                  query: asked,
                  previous_from: comparison.from,
                  previous_to: comparison.to,
                })
              } else {
                comparisonRun.reset()
                run.mutate(asked)
              }
            }}
          >
            <Field
              className={styles.wide}
              label="Ask in natural language"
              value={query.question}
              onChange={(event) => {
                const question = event.target.value
                const match = schema.data.templates.find(
                  (item) => item.question.toLowerCase() === question.trim().toLowerCase(),
                )
                if (match) applyTemplate(match)
                else setQuery({ ...query, question, template: undefined })
              }}
              hint="Known questions synchronize the structured controls; changing the structure rewrites this sentence."
            />
            <Select
              label="Time"
              value={range}
              options={[
                ...(Object.keys(RANGES) as Range[]).map((value) => ({
                  value,
                  label: RANGE_LABELS[value],
                })),
                { value: '', label: 'From and to…' },
              ]}
              onChange={(event) => choose(isRange(event.target.value) ? event.target.value : '')}
            />
            {range ? null : (
              <>
                <Field
                  label="From"
                  type="datetime-local"
                  hint={timeZoneLabel}
                  value={wallTime(query.from)}
                  onChange={(event) => setQuery({ ...query, from: instant(event.target.value) })}
                />
                <Field
                  label="To"
                  type="datetime-local"
                  hint={timeZoneLabel}
                  value={wallTime(query.to)}
                  onChange={(event) => setQuery({ ...query, to: instant(event.target.value) })}
                />
              </>
            )}
            <Select
              label="Source / plane"
              value={query.source}
              options={SOURCE_OPTIONS}
              onChange={(event) => {
                const source = event.target.value as ExplorerSource
                changeSource(source)
                if (!comparisonSources.includes(source)) setComparison(null)
              }}
            />
            <GrammarListField
              locationKey={location?.href}
              label="Dimensions"
              allowed={sourceFields?.dimensions}
              value={query.dimensions}
              onChange={(dimensions) => updateStructure({ dimensions })}
            />
            <GrammarListField
              locationKey={location?.href}
              label="Group by"
              value={query.groupings}
              onChange={(groupings) => updateStructure({ groupings })}
            />
            <GrammarListField
              locationKey={location?.href}
              label="Measures"
              allowed={sourceFields?.measures}
              value={query.measures}
              onChange={(measures) => updateStructure({ measures })}
            />
            <Select
              label="Visualization"
              value={query.visualization}
              options={schema.data.visualizations.map((value) => ({ value, label: value }))}
              onChange={(event) =>
                setQuery({ ...query, visualization: event.target.value as ExplorerVisualization })
              }
            />
            <Select
              label="Filter dimension"
              value={filterKey}
              options={[
                { value: '', label: 'No filter' },
                ...query.dimensions.map((value) => ({ value, label: value })),
              ]}
              onChange={(event) => {
                setFilterKey(event.target.value)
                updateFilter('', '')
              }}
            />
            <Field
              label="Filter exact value"
              list="explorer-filter-values"
              value={filterKey ? (query.filters[filterKey] ?? '') : ''}
              disabled={!filterKey}
              onChange={(event) => updateFilter(filterKey, event.target.value)}
            />
            <datalist id="explorer-filter-values">
              {suggestionValues.map((value) => (
                <option key={value} value={value} />
              ))}
            </datalist>
            <label
              className={styles.compareToggle}
              aria-disabled={comparisonSupported ? undefined : true}
            >
              <input
                type="checkbox"
                checked={comparison !== null}
                disabled={!comparisonSupported}
                onChange={(event) =>
                  setComparison(event.target.checked ? precedingWindow(query) : null)
                }
              />
              <span>Compare with another period</span>
            </label>
            {!comparisonSupported ? (
              <p className={styles.comparisonHint}>
                This source exposes only a current snapshot. Choose Flow, Changes, Topology,
                Endpoints, or TLS for exact two-window comparison.
              </p>
            ) : null}
            {comparison ? (
              <>
                <Field
                  label="Previous from"
                  type="datetime-local"
                  value={wallTime(comparison.from)}
                  onChange={(event) =>
                    setComparison({
                      ...comparison,
                      from: instant(event.target.value),
                    })
                  }
                />
                <Field
                  label="Previous to"
                  type="datetime-local"
                  value={wallTime(comparison.to)}
                  onChange={(event) =>
                    setComparison({
                      ...comparison,
                      to: instant(event.target.value),
                    })
                  }
                />
              </>
            ) : null}
            <div className={styles.preview} aria-label="Readable query preview">
              <span>{comparison ? 'Current query preview' : 'Query preview'}</span>
              <code>{preview(query)}</code>
              {comparison ? (
                <>
                  <span>Previous query preview</span>
                  <code>{preview({ ...query, from: comparison.from, to: comparison.to })}</code>
                </>
              ) : null}
            </div>
            <div className={styles.actions}>
              <Button
                type="submit"
                variant="primary"
                disabled={run.isPending || comparisonRun.isPending}
              >
                {comparisonRun.isPending
                  ? 'Comparing…'
                  : run.isPending
                    ? 'Running…'
                    : comparison
                      ? 'Compare periods'
                      : 'Run query'}
              </Button>
              <Link to={link}>Stable view link</Link>
            </div>
          </form>
          <div className={styles.saved}>
            <SavedViews
              surface="explorer"
              filters={savedState(query, comparison, range)}
              onApply={applySaved}
              placeholder="Explorer view"
            />
          </div>
        </CardBody>
      </Card>

      {run.isError || comparisonRun.isError ? (
        <ErrorState
          description={
            comparison
              ? 'The comparison failed inside the authorized tenant scope. Check both absolute windows and source availability.'
              : 'The query failed inside the authorized tenant scope.'
          }
        />
      ) : null}
      {comparisonRun.data ? (
        <Card>
          <CardHeader
            title="Period comparison"
            actions={
              <div className={styles.actions}>
                <Badge tone="neutral">{comparisonRun.data.state.replace('_', ' ')}</Badge>
                <Badge tone="neutral">{comparisonRun.data.contract_version}</Badge>
                {evidenceLink ? <Link to={evidenceLink}>Open evidence</Link> : null}
                {comparisonRun.data.rows.length > 0 ? (
                  <Button size="sm" onClick={() => downloadComparison(comparisonRun.data)}>
                    Download a spreadsheet
                  </Button>
                ) : null}
              </div>
            }
          />
          <CardBody>
            <div className={styles.comparisonReceipts}>
              <p className={styles.receipt}>
                <strong>Current</strong> <code>{comparisonRun.data.current_preview}</code>
              </p>
              <p className={styles.receipt}>
                <strong>Previous</strong> <code>{comparisonRun.data.previous_preview}</code>
              </p>
            </div>
            <ComparisonExecutionReceipt receipt={comparisonRun.data.execution} />
            {comparisonRun.data.rows.length ? (
              <ChartShell
                title="Current versus previous"
                legend={<span>Exact aligned values; aggregation is declared per row</span>}
              >
                <ComparisonBars rows={comparisonRun.data.rows} />
              </ChartShell>
            ) : null}
            <Table
              caption="Explorer period comparison results"
              columns={comparisonColumns}
              rows={comparisonRun.data.rows}
              rowKey={(row) => `${JSON.stringify(row.group)}:${row.measure}`}
              empty="Neither authorized window contains comparable numeric evidence."
            />
            {comparisonRun.data.state === 'current_only' ? (
              <p className={styles.note}>
                The previous window has no authorized rows. Previous values and deltas remain
                undefined.
              </p>
            ) : null}
            {comparisonRun.data.state === 'previous_only' ? (
              <p className={styles.note}>
                The current window has no authorized rows. Current values and deltas remain
                undefined.
              </p>
            ) : null}
            {comparisonRun.data.state === 'empty' ? (
              <p className={styles.note}>
                Neither window has authorized rows. Explorer will not turn missing evidence into a
                zero.
              </p>
            ) : null}
            {comparisonRun.data.current_truncated ||
            comparisonRun.data.previous_truncated ||
            comparisonRun.data.rows_truncated ? (
              <p className={styles.note}>
                This comparison is partial because a bounded row limit was reached. Narrow both
                windows or add a filter before interpreting the delta.
              </p>
            ) : null}
          </CardBody>
        </Card>
      ) : null}
      {run.data ? (
        <Card>
          <CardHeader
            title="Exact results"
            actions={
              <div className={styles.actions}>
                {evidenceLink ? <Link to={evidenceLink}>Open evidence</Link> : null}
                {run.data.rows.length > 0 ? (
                  <Button
                    size="sm"
                    onClick={() =>
                      downloadCSV(
                        csvFileName('explorer', run.data.query.source, run.data.query.from),
                        tableCSV(
                          run.data.columns.map((column) => column.key),
                          run.data.rows,
                        ),
                      )
                    }
                  >
                    Download a spreadsheet
                  </Button>
                ) : null}
              </div>
            }
          />
          <CardBody>
            <p className={styles.receipt}>
              <code>{run.data.preview}</code>
            </p>
            <ExecutionReceipt receipt={run.data.execution} />
            {run.data.rows.length > 0 ? (
              <ResultChart
                query={run.data.query}
                rows={run.data.rows}
                columns={run.data.columns}
                locale={locale}
              />
            ) : null}
            <Table
              caption="Explorer exact-value results"
              columns={columns}
              rows={run.data.rows}
              rowKey={(row) => JSON.stringify(row)}
              empty="No authorized rows matched this query."
            />
            <EntityCurrentPivot ips={currentPivotIPs} source="explorer" />
            {run.data.truncated ? (
              <p className={styles.note}>
                Results were capped. Narrow the time range or add a filter.
              </p>
            ) : null}
            <ExplainView
              surface="explorer"
              question={query.question}
              subject={query.filters}
              pivotContext={{
                from: query.from,
                to: query.to,
                filters: query.filters,
                returnTo: link,
              }}
            />
          </CardBody>
        </Card>
      ) : null}
    </Page>
  )
}
