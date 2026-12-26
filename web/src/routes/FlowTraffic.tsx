// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useFlowQueryView } from '../api/flowViews'
import { useAlertQuerySource } from '../api/alerts'
import { useFlowSenders } from '../api/flowSenders'
import {
  useFlowTop,
  type FlowFilter,
  type FlowFilterField,
  type FlowGroupBy,
  type FlowTopRow,
} from '../api/planes'
import { useAuth } from '../auth/useAuth'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  LoadingState,
  PlanesPreview,
  Select,
  Table,
  type Column,
} from '../components'
import { TimeSeries } from '../components/TimeSeries'
import type { MessageKey } from '../i18n/messages'
import { formatInteger, formatScaledBitRate, formatScaledBytes } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { useTime } from '../time/useTime'
import { FlowSankeyView } from '../viz/PlaneRelationships'
import {
  FLOW_FINELY,
  FLOW_GROUPS,
  FLOW_RANGES,
  FLOW_RANGE_KEYS,
  flowRateSeries,
  flowViewFrom,
  flowViewParams,
  totalRate,
  wholeBy,
  type FlowRange,
  type FlowView,
} from './flowView'
import { SavedViews } from './listControls'
import { PublicDataPrompt } from './PublicData'
import { limitOf, pageFilters } from './trafficRule'
import { filterWords } from './trafficSubject'
import styles from './planes.module.css'

const ROWS = 10

const GROUP_LABELS: Record<FlowGroupBy, MessageKey> = {
  site: 'planes.flow.group.site',
  exporter: 'planes.flow.group.exporter',
  src: 'planes.flow.group.src',
  dst: 'planes.flow.group.dst',
  pair: 'planes.flow.group.pair',
  port: 'planes.flow.group.port',
  as_name: 'planes.flow.group.asName',
  src_asn: 'planes.flow.group.srcAsn',
  dst_asn: 'planes.flow.group.dstAsn',
  src_country: 'planes.flow.group.srcCountry',
  dst_country: 'planes.flow.group.dstCountry',
  protocol: 'planes.flow.group.protocol',
}

const filterLabel = (field: FlowFilterField): MessageKey =>
  GROUP_LABELS[field === 'group_port' ? 'port' : field === 'group_as_name' ? 'as_name' : field]

/** What a row stands for as one line, for names that are read out. */
const rowText = (row: FlowTopRow) => (row.detail ? `${row.key} → ${row.detail}` : row.key)

/** A router goes by its name and a port by its service; the rest by its key. */
function rowWords(by: FlowGroupBy, row: FlowTopRow): { title: string; under?: string } {
  if ((by === 'exporter' || by === 'port') && row.detail)
    return { title: row.detail, under: row.key }
  const named = (name?: string, address?: string) => (name ? `${name} (${address})` : address)
  return { title: named(row.name, row.key) ?? '', under: named(row.detail_name, row.detail) }
}

function filtersForRow(by: FlowGroupBy, row: FlowTopRow): FlowFilter[] {
  if (by === 'pair')
    return [
      { field: 'src', value: row.key } as const,
      { field: 'dst', value: row.detail ?? '' } as const,
    ].filter((filter) => filter.value !== '')
  if (by === 'as_name') return [{ field: 'group_as_name', value: row.key }]
  if (by === 'port') return [{ field: 'group_port', value: row.key }]
  return [{ field: by, value: row.key }]
}

/** Who uses the network most: by site, router, address, service or network. */
export function FlowTraffic() {
  const [params] = useSearchParams()
  const rule = params.get('traffic_of')
  return rule ? <TrafficOfRule viewID={rule} /> : <TopTraffic />
}

/** Turns the query of a traffic rule into this page's own filters. What they cannot say opens in
 * the Explorer, which runs it at once. */
function TrafficOfRule({ viewID }: { viewID: string }) {
  const { t } = useI18n()
  const { tenant, user, permissions } = useAuth()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const { range } = flowViewFrom((key) => params.get(key))
  const saved = useFlowQueryView(viewID, `${tenant.id}:${user.id}`)
  // api-error-covered: senders — without the names of the sites, the Explorer shows the same traffic
  const senders = useFlowSenders()
  // api-error-covered: rule — without the limit the page shows the traffic alone
  const rule = useAlertQuerySource(
    tenant.id,
    params.get('rule'),
    ['alert.read', 'ai.query', 'flow.read'].every((one) => permissions.includes(one)),
  )
  const view = saved.data
  const waiting = senders.isPending || rule.isLoading
  const routers = senders.data?.items
  const limit = rule.data && limitOf(rule.data)
  useEffect(() => {
    if (!view || waiting) return
    const filters = pageFilters(view.definition.plan?.filter, routers ?? [])
    void navigate(
      filters
        ? `/planes/flow?${new URLSearchParams(flowViewParams({ by: 'pair', range, filters, limit }))}`
        : `/explore?native_flow=1&run=1&flow_view=${encodeURIComponent(viewID)}`,
      { replace: true },
    )
  }, [limit, navigate, range, routers, view, viewID, waiting])
  return saved.isError ? (
    <ErrorState description={saved.error.message} />
  ) : (
    <LoadingState label={t('planes.flow.top.loading')} />
  )
}

function TopTraffic() {
  const { locale, t } = useI18n()
  const { format } = useTime()
  const [params, setParams] = useSearchParams()
  const view = useMemo(() => flowViewFrom((key) => params.get(key)), [params])
  const { by, range, filters, limit } = view
  const show = (next: Partial<FlowView>) => {
    const out = new URLSearchParams(params)
    for (const key of ['flow_by', 'flow_range', 'flow_filters', 'flow_limit']) out.delete(key)
    // A limit is for the traffic of its rule, and for no other.
    const kept = next.filters ? { ...view, limit: undefined } : view
    for (const [key, value] of Object.entries(flowViewParams({ ...kept, ...next })))
      out.set(key, value)
    setParams(out, { replace: true })
  }
  const top = useFlowTop(by, range, ROWS, filters, FLOW_RANGES[range].bucket)
  const rows = top.data?.items ?? []
  const chart = useMemo(
    () => (top.data ? flowRateSeries(top.data, range, top.dataUpdatedAt) : undefined),
    [top.data, top.dataUpdatedAt, range],
  )
  // api-error-covered: whole — the page then shows the largest contributors, without the limit
  const whole = useFlowTop(
    wholeBy(filters),
    range,
    ROWS,
    filters,
    FLOW_FINELY[range].bucket,
    limit !== undefined,
  )
  const total = useMemo(
    () => (limit && whole.data ? totalRate(whole.data, range, whole.dataUpdatedAt) : undefined),
    [limit, range, whole.data, whole.dataUpdatedAt],
  )
  // api-error-covered: senders — a router then goes by its address
  const senders = useFlowSenders()
  const measured = top.data?.measured_seconds ?? FLOW_RANGES[range].seconds
  // Whoever asks for the routers, or for one of them, gets what they reported.
  const once =
    by !== 'exporter' &&
    !filters.some((filter) => filter.field === 'exporter') &&
    rows.some((row) => (row.exporter_count ?? 0) > 1)
  const averageRate = (row: FlowTopRow) => (row.bytes * 8) / measured
  const most = Math.max(...rows.map((row) => row.bytes), 1)
  const narrowed = (row: FlowTopRow) => [
    ...filters,
    ...filtersForRow(by, row).filter(
      (one) => !filters.some((has) => has.field === one.field && has.value === one.value),
    ),
  ]

  const contributor = (row: FlowTopRow, className = styles.contributorButton) => {
    const { title, under } = rowWords(by, row)
    return (
      <Button
        variant="ghost"
        size="sm"
        className={className}
        onClick={() => show({ filters: narrowed(row) })}
        aria-label={t('planes.flow.filter.narrow', { value: rowText(row) })}
        data-flow-top-field="contributor"
      >
        <span>
          <strong>{title}</strong>
          {under ? <span className={`${styles.muted} block`}>{under}</span> : null}
        </span>
      </Button>
    )
  }
  const observation = (row: FlowTopRow) => {
    const count = row.exporter_count ?? 0
    const canInspect = count > 0 && by !== 'exporter'
    return (
      <div
        className={styles.observationEvidence}
        data-flow-observation-evidence
        data-flow-known-observers={count > 0 ? 'true' : 'false'}
      >
        <Badge tone={count > 1 ? 'info' : 'neutral'}>
          {count === 0
            ? t('planes.flow.observation.unavailable')
            : count === 1
              ? t('planes.flow.observation.one')
              : t('planes.flow.observation.many', { count })}
        </Badge>
        {canInspect ? (
          <Button
            variant="ghost"
            size="sm"
            className={styles.observationAction}
            onClick={() => show({ by: 'exporter', filters: narrowed(row) })}
            aria-label={
              count === 1
                ? t('planes.flow.observation.viewLabel.one', { value: rowText(row) })
                : t('planes.flow.observation.viewLabel.many', { count, value: rowText(row) })
            }
            data-flow-exporter-action
          >
            {count === 1
              ? t('planes.flow.observation.view.one')
              : t('planes.flow.observation.view.many', { count })}
          </Button>
        ) : null}
      </div>
    )
  }
  const rateCell = (row: FlowTopRow) => (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span aria-hidden="true" className="h-1.5 w-20 overflow-hidden rounded-pill bg-muted">
        <span
          className="block h-full rounded-pill bg-status-info"
          style={{ width: `${(row.bytes / most) * 100}%` }}
        />
      </span>
      <strong dir="ltr">{formatScaledBitRate(averageRate(row), locale)}</strong>
    </span>
  )
  const byNetwork = by === 'as_name' || by === 'src_asn' || by === 'dst_asn'
  const columns: Column<FlowTopRow>[] = [
    {
      key: 'key',
      header: t(GROUP_LABELS[by]),
      render: (row) => contributor(row),
    },
    {
      key: 'rate',
      header: t('planes.flow.column.rate'),
      numeric: true,
      render: rateCell,
    },
    {
      key: 'bytes',
      header: t('planes.flow.column.bytes'),
      numeric: true,
      render: (row) => (
        <span className="whitespace-nowrap">{formatScaledBytes(row.bytes, locale)}</span>
      ),
    },
    {
      key: 'packets',
      header: t('planes.flow.column.packets'),
      numeric: true,
      render: (row) => formatInteger(row.packets, locale),
    },
    {
      key: 'flows',
      header: t('planes.flow.column.flows'),
      numeric: true,
      render: (row) => formatInteger(row.flows, locale),
    },
    { key: 'observation', header: t('planes.flow.column.observation'), render: observation },
  ]

  return (
    <Card>
      <CardHeader
        title={t('planes.flow.top.title')}
        description={[
          measured < FLOW_RANGES[range].seconds
            ? t('planes.flow.top.partial', {
                from: format(new Date(top.dataUpdatedAt - measured * 1000)).text,
              })
            : t('planes.flow.top.description'),
          ...(once ? [t('planes.flow.top.once')] : []),
        ].join(' ')}
        actions={
          <span className="flex flex-wrap items-end gap-3">
            <Select
              label={t('planes.flow.group.label')}
              value={by}
              onChange={(event) => show({ by: event.target.value as FlowGroupBy })}
              options={FLOW_GROUPS.map((value) => ({ value, label: t(GROUP_LABELS[value]) }))}
            />
            <Select
              label={t('planes.flow.range.label')}
              value={range}
              onChange={(event) => show({ range: event.target.value as FlowRange })}
              options={FLOW_RANGE_KEYS.map((value) => ({
                value,
                label: t(`planes.flow.range.${value}`),
              }))}
            />
          </span>
        }
      />
      <CardBody>
        <div className={styles.filterBar} aria-label={t('planes.flow.filter.active')}>
          <span className={styles.muted}>{t('planes.flow.filter.active')}</span>
          {filters.length === 0 ? (
            <span className={styles.muted}>{t('planes.flow.filter.none')}</span>
          ) : (
            filters.map((filter) => (
              <Button
                key={`${filter.field}-${filter.value}`}
                size="sm"
                variant="secondary"
                className={styles.filterChip}
                aria-label={t('planes.flow.filter.remove', {
                  field: filter.field,
                  value: filterWords(filter, senders.data?.items ?? []),
                })}
                onClick={() => show({ filters: filters.filter((one) => one !== filter) })}
              >
                <span>{t(filterLabel(filter.field))}</span>
                <strong>{filterWords(filter, senders.data?.items ?? [])}</strong>
                <span aria-hidden="true">×</span>
              </Button>
            ))
          )}
          {filters.length > 0 ? (
            <Button size="sm" variant="ghost" onClick={() => show({ filters: [] })}>
              {t('planes.flow.filter.clear')}
            </Button>
          ) : null}
        </div>
        {top.isLoading ? (
          <LoadingState label={t('planes.flow.top.loading')} />
        ) : top.isError ? (
          <ErrorState description={t('planes.flow.top.error')} />
        ) : rows.length === 0 ? (
          <Table
            caption={t('planes.flow.top.caption')}
            columns={columns}
            rows={rows}
            rowKey={rowText}
            empty={
              byNetwork ? (
                // There may be traffic all the same: private addresses belong to no such network.
                <EmptyState
                  title={t('planes.flow.top.unnamed.title')}
                  description={t('planes.flow.top.unnamed.description')}
                  action={<PublicDataPrompt source="networks" />}
                />
              ) : (
                <EmptyState
                  title={t('planes.flow.top.empty.title')}
                  description={t('planes.flow.top.empty.description')}
                  preview={<PlanesPreview />}
                />
              )
            }
          />
        ) : (
          <div className={styles.visualStack}>
            {limit && whole.isPending ? (
              <LoadingState label={t('planes.flow.top.loading')} />
            ) : limit && total && total.timestamps.length > 0 ? (
              <>
                <p>{t('planes.flow.limit.note', { limit: formatScaledBitRate(limit, locale) })}</p>
                <TimeSeries
                  timestamps={total.timestamps}
                  series={[
                    { label: t('planes.flow.limit.all'), values: total.values },
                    {
                      label: t('planes.flow.limit.line'),
                      values: total.timestamps.map(() => limit),
                    },
                  ]}
                  label={t('planes.flow.series.label')}
                  plotHeight="calc(var(--space-8) * 7)"
                  formatValue={(value) => formatScaledBitRate(value, locale)}
                />
              </>
            ) : chart && chart.timestamps.length > 0 && chart.series.length > 0 ? (
              <TimeSeries
                timestamps={chart.timestamps}
                series={chart.series.map(({ row, values }) => ({
                  label: by === 'pair' ? rowText(row) : rowWords(by, row).title,
                  values,
                }))}
                label={t('planes.flow.series.label')}
                plotHeight="calc(var(--space-8) * 7)"
                formatValue={(value) => formatScaledBitRate(value, locale)}
              />
            ) : null}
            <div className={styles.flowTalkersDesktop} data-flow-top-desktop>
              <Table
                caption={t('planes.flow.top.caption')}
                columns={columns}
                rows={rows}
                rowKey={rowText}
              />
            </div>
            <ul
              className={styles.flowTalkersMobile}
              aria-label={t('planes.flow.top.caption')}
              data-flow-top-mobile
            >
              {rows.map((row) => (
                <li
                  key={rowText(row)}
                  className={styles.flowTalkerRecord}
                  data-flow-top-mobile-record
                >
                  <div className={styles.flowTalkerHeader}>
                    {contributor(
                      row,
                      `${styles.contributorButton} ${styles.flowTalkerContributor}`,
                    )}
                    <span data-flow-top-field="observation">{observation(row)}</span>
                  </div>
                  <dl className={styles.flowTalkerFacts}>
                    <div data-flow-top-field="rate">
                      <dt>{t('planes.flow.column.rate')}</dt>
                      <dd>{formatScaledBitRate(averageRate(row), locale)}</dd>
                    </div>
                    <div data-flow-top-field="bytes">
                      <dt>{t('planes.flow.column.bytes')}</dt>
                      <dd>{formatScaledBytes(row.bytes, locale)}</dd>
                    </div>
                    <div data-flow-top-field="packets">
                      <dt>{t('planes.flow.column.packets')}</dt>
                      <dd>{formatInteger(row.packets, locale)}</dd>
                    </div>
                    <div data-flow-top-field="flows">
                      <dt>{t('planes.flow.column.flows')}</dt>
                      <dd>{formatInteger(row.flows, locale)}</dd>
                    </div>
                  </dl>
                </li>
              ))}
            </ul>
            {/* Only a pair has two ends to draw a ribbon between. */}
            {by === 'pair' ? <FlowSankeyView rows={rows} /> : null}
          </div>
        )}
        <div className="mt-4 flex flex-wrap items-end gap-3 border-t border-border pt-4">
          <SavedViews
            surface="flow"
            filters={flowViewParams(view)}
            onApply={(saved) => show(flowViewFrom((key) => saved[key]))}
            placeholder={t('planes.flow.view.placeholder')}
          />
          <Link className="text-data" to="/explore?native_flow=1">
            {t('planes.flow.explorer')}
          </Link>
        </div>
      </CardBody>
    </Card>
  )
}
