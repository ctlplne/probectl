// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Navigate, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import styles from './planes.module.css'
import { cn } from '../lib/cn'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  DeviceCollectionOutcomesCard,
  DeviceTrapsCard,
  EmptyState,
  ErrorState,
  FlowIngestQualityCard,
  LoadingState,
  PlanesPreview,
  Select,
  Table,
  type Column,
} from '../components'
import { useEndpoints, type EndpointView } from '../api/endpoints'
import {
  useBgpEvents,
  useDeviceConfigs,
  useDeviceNeighbors,
  useDeviceSyslog,
  useFlowAnomalies,
  useFlowCapacity,
  useFlowTop,
  type BgpEvent,
  type DeviceConfigVersion,
  type DeviceNeighborEvidence,
  type DeviceSyslogEvent,
  type FlowFilter,
  type FlowGroupBy,
  type FlowTopRow,
} from '../api/planes'
import { useTopology, type TopoEdge, type TopoNode } from '../api/topology'
import { DateTime } from '../time/DateTime'
import { useI18n } from '../i18n/useI18n'
import type { MessageKey } from '../i18n/messages'
import {
  formatDecimal,
  formatInteger,
  formatScaledBitRate,
  formatScaledBytes,
} from '../i18n/number'
import { BgpAsPathView, FlowSankeyView } from '../viz/PlaneRelationships'
import { TimeSeries } from '../components/TimeSeries'
import {
  parsePivotContext,
  planePivotHref,
  replacePivotContext,
  type PlaneID,
} from './pivotContext'
import { ExplainView } from './ExplainView'
import { BGPVisibilityPanel } from './BGPVisibilityPanel'
import { BMPSessionHistory } from './BMPSessionHistory'
import { IdentityConflictsCard } from './IdentityConflictsCard'
import { DevicesCard, InterfacesCard } from '../components/DeviceHealthCards'
import { DeviceMetricsCard } from '../components/DeviceMetricsCard'
import { DeviceDiscoveryCard } from '../components/DeviceDiscoveryCard'
import { DeviceSyslogPatternsCard } from '../components/DeviceSyslogPatternsCard'
import { ConfigDiffDialog, type ConfigComparison } from './ConfigDiffDialog'
import { DeviceConfigPolicyAction } from './DeviceConfigPolicyDialog'
import { DevicePhysicalInventoryCard } from './DevicePhysicalInventoryCard'
import { ConfigArchiveBinding } from '../components/ConfigArchiveBinding'
import { findPreviousConfig } from './configDiff'

interface Plane {
  id: PlaneID
  labelKey: MessageKey
}

const PLANES: Plane[] = [
  { id: 'bgp', labelKey: 'planes.tab.bgp' },
  { id: 'flow', labelKey: 'planes.tab.flow' },
  { id: 'device', labelKey: 'planes.tab.device' },
  { id: 'ebpf', labelKey: 'planes.tab.ebpf' },
]

function isPlaneID(value: string | undefined): value is PlaneID {
  return PLANES.some((plane) => plane.id === value)
}

const EMPTY_TOPO_NODES: TopoNode[] = []
const EMPTY_TOPO_EDGES: TopoEdge[] = []
const EMPTY_BGP_EVENTS: BgpEvent[] = []

function compact(n: number, locale: string): string {
  return formatInteger(n, locale)
}

function bytes(n: number | undefined, locale: string): string {
  return formatScaledBytes(n, locale)
}

function rate(n: number | undefined, locale: string): string {
  return formatScaledBitRate(n, locale)
}

function labelFor(nodes: TopoNode[], id: string): string {
  return nodes.find((n) => n.id === id)?.label ?? id
}

function edgesOf(edges: TopoEdge[], kind: string): TopoEdge[] {
  return edges.filter((e) => e.kind === kind)
}

function nodesOf(nodes: TopoNode[], kind: string): TopoNode[] {
  return nodes.filter((n) => n.kind === kind)
}

function toneForCount(n: number) {
  return n > 0 ? 'success' : 'warning'
}

export function PlanesPage() {
  const { plane } = useParams()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const parsedPivot = useMemo(() => parsePivotContext(params), [params])
  const pivotContext = parsedPivot.context
  const requestedConfigID = params.get('config') ?? undefined
  const requestedPreviousConfigID = params.get('previous_config') ?? undefined
  const { locale, t } = useI18n()
  const active: PlaneID = isPlaneID(plane) ? plane : 'bgp'
  const [flowBy, setFlowBy] = useState<FlowGroupBy>('src')
  const [flowFilters, setFlowFilters] = useState<FlowFilter[]>([])
  const topology = useTopology()
  const bgpEvents = useBgpEvents(50)
  const endpoints = useEndpoints()
  const topTalkers = useFlowTop(flowBy, '1h', 8, flowFilters)
  const capacity = useFlowCapacity('1h', '5m')
  const anomalies = useFlowAnomalies('1h', '5m')
  const deviceSyslog = useDeviceSyslog(5)
  const deviceConfigs = useDeviceConfigs(5)
  const devicePivotConfigs = useDeviceConfigs(
    requestedPreviousConfigID ? 2 : 500,
    Boolean(requestedConfigID),
    requestedConfigID && requestedPreviousConfigID
      ? [requestedConfigID, requestedPreviousConfigID]
      : [],
  )
  const deviceNeighbors = useDeviceNeighbors(100)

  const nodes = topology.data?.nodes ?? EMPTY_TOPO_NODES
  const edges = topology.data?.edges ?? EMPTY_TOPO_EDGES
  const routingEdges = useMemo(() => edgesOf(edges, 'routing'), [edges])
  const flowEdges = useMemo(() => edgesOf(edges, 'flow'), [edges])
  const deviceEdges = useMemo(() => edgesOf(edges, 'device'), [edges])
  const physicalEdges = useMemo(() => edgesOf(edges, 'physical'), [edges])
  const serviceNodes = useMemo(() => nodesOf(nodes, 'service'), [nodes])
  const prefixNodes = useMemo(() => nodesOf(nodes, 'prefix'), [nodes])
  const asNodes = useMemo(() => nodesOf(nodes, 'as'), [nodes])
  const deviceNodes = useMemo(() => nodesOf(nodes, 'device'), [nodes])
  const endpointItems = endpoints.data?.items ?? []
  const flowBytes = (topTalkers.data?.items ?? []).reduce((sum, row) => sum + row.bytes, 0)
  const latestCapacity = [...(capacity.data?.items ?? [])].sort((a, b) =>
    b.ts.localeCompare(a.ts),
  )[0]
  const impairedEndpoints = endpointItems.filter((e) => e.slow).length
  // A source can report a hijack before any route of it is on the map.
  const routingAnomalies = bgpEvents.data?.items.length ?? 0
  const onlyAnomalies = routingEdges.length === 0 && routingAnomalies > 0
  const requestConfigComparison = useCallback(
    (currentID: string, previousID: string) => {
      const next = new URLSearchParams(params)
      next.set('config', currentID)
      next.set('previous_config', previousID)
      setParams(next)
    },
    [params, setParams],
  )
  const closeConfigComparison = useCallback(() => {
    const next = new URLSearchParams(params)
    next.delete('config')
    next.delete('previous_config')
    setParams(next, { replace: true })
  }, [params, setParams])
  const setActive = (next: PlaneID) => {
    void navigate(planePivotHref(next, pivotContext))
  }

  useEffect(() => {
    const selectionUnavailable = Boolean(
      pivotContext.selection &&
      !topology.isLoading &&
      pivotContext.selection.kind === 'entity' &&
      !nodes.some((node) => node.id === pivotContext.selection?.id),
    )
    if (selectionUnavailable || (parsedPivot.hasContract && !parsedPivot.referencesValid)) {
      setParams(replacePivotContext(params, { ...pivotContext, selection: undefined }), {
        replace: true,
      })
    }
  }, [
    nodes,
    params,
    parsedPivot.hasContract,
    parsedPivot.referencesValid,
    pivotContext,
    setParams,
    topology.isLoading,
  ])

  if (plane && !isPlaneID(plane)) {
    return <Navigate to={planePivotHref('bgp', pivotContext)} replace />
  }

  return (
    <Page
      title={t('planes.page.title')}
      subtitle={t('planes.page.subtitle')}
      actions={<PlaneTabs active={active} onChange={setActive} />}
    >
      <div className={styles.planeContent}>
        <div className={styles.overview} data-plane-overview>
          <PlaneStat
            title={t('planes.stat.bgp.title')}
            value={routingEdges.length || routingAnomalies}
            detail={
              onlyAnomalies
                ? t('planes.stat.bgp.anomalies')
                : t('planes.stat.bgp.detail', {
                    prefixes: compact(prefixNodes.length, locale),
                    ases: compact(asNodes.length, locale),
                  })
            }
            tone={onlyAnomalies ? 'warning' : toneForCount(routingEdges.length)}
            onOpen={() => setActive('bgp')}
            locale={locale}
          />
          <PlaneStat
            title={t('planes.stat.flow.title')}
            value={topTalkers.data?.items.length ?? 0}
            detail={t('planes.stat.flow.detail', { bytes: bytes(flowBytes, locale) })}
            tone={toneForCount(topTalkers.data?.items.length ?? 0)}
            onOpen={() => setActive('flow')}
            locale={locale}
          />
          <PlaneStat
            title={t('planes.stat.device.title')}
            value={deviceNodes.length + endpointItems.length}
            detail={t('planes.stat.device.detail', {
              count: compact(impairedEndpoints, locale),
            })}
            tone={toneForCount(deviceNodes.length + endpointItems.length)}
            onOpen={() => setActive('device')}
            locale={locale}
          />
          <PlaneStat
            title={t('planes.stat.ebpf.title')}
            value={flowEdges.length}
            detail={t('planes.stat.ebpf.detail', {
              count: compact(serviceNodes.length, locale),
            })}
            tone={toneForCount(flowEdges.length)}
            onOpen={() => setActive('ebpf')}
            locale={locale}
          />
        </div>

        {active === 'bgp' ? (
          <BGPPanel
            events={bgpEvents.data?.items ?? EMPTY_BGP_EVENTS}
            eventsLoading={bgpEvents.isLoading}
            eventsError={bgpEvents.isError}
            isLoading={topology.isLoading}
            isError={topology.isError}
            nodes={nodes}
            routingEdges={routingEdges}
            coverage={topology.data?.coverage?.routing_edges ?? 0}
          />
        ) : null}
        {active === 'flow' ? (
          <>
            {capacity.isError ? (
              <ErrorState description="Could not load flow capacity samples." />
            ) : null}
            <FlowPanel
              flowBy={flowBy}
              onFlowBy={setFlowBy}
              filters={flowFilters}
              onFilters={setFlowFilters}
              topTalkers={topTalkers}
              anomalies={anomalies}
              latestCapacity={latestCapacity}
            />
          </>
        ) : null}
        {active === 'device' ? (
          <DevicePanel
            isLoading={topology.isLoading || endpoints.isLoading}
            isError={topology.isError || endpoints.isError}
            nodes={nodes}
            deviceEdges={deviceEdges}
            physicalEdges={physicalEdges}
            deviceNodes={deviceNodes}
            endpoints={endpointItems}
            collectorRunning={endpoints.data?.collector_running}
            syslog={deviceSyslog.data?.items ?? []}
            configs={deviceConfigs.data?.items ?? []}
            comparisonConfigs={devicePivotConfigs.data?.items ?? []}
            neighbors={deviceNeighbors.data?.items ?? []}
            neighborsRunning={deviceNeighbors.data?.collection_running}
            neighborsTruncated={deviceNeighbors.data?.truncated}
            neighborRetentionHours={deviceNeighbors.data?.retention.stale_retention_hours}
            neighborsLoading={deviceNeighbors.isLoading}
            neighborsError={deviceNeighbors.isError}
            opsLoading={deviceSyslog.isLoading || deviceConfigs.isLoading}
            opsError={deviceSyslog.isError || deviceConfigs.isError}
            comparisonLoading={devicePivotConfigs.isLoading}
            comparisonError={devicePivotConfigs.isError}
            requestedConfigID={requestedConfigID}
            requestedPreviousConfigID={requestedPreviousConfigID}
            onRequestConfig={requestConfigComparison}
            onCloseConfig={closeConfigComparison}
            returnHref={pivotContext.returnTo}
          />
        ) : null}
        {active === 'ebpf' ? (
          <EBPFPanel
            isLoading={topology.isLoading}
            isError={topology.isError}
            nodes={nodes}
            flowEdges={flowEdges}
            serviceNodes={serviceNodes}
          />
        ) : null}

        <div className={styles.explain}>
          <ExplainView
            surface={`plane:${active}`}
            question={`Explain the currently displayed ${active} plane using only exact evidence from the current entity, filters, and time window.`}
            subject={{
              plane: active,
              node:
                pivotContext.selection?.kind === 'entity' ? pivotContext.selection.id : undefined,
              type: active === 'bgp' ? 'routing' : active,
            }}
            pivotContext={pivotContext}
          />
        </div>
      </div>
    </Page>
  )
}

function PlaneTabs({ active, onChange }: { active: PlaneID; onChange: (plane: PlaneID) => void }) {
  const { t } = useI18n()
  return (
    <div className={styles.tabs} role="tablist" aria-label={t('planes.tabs.aria')}>
      {PLANES.map((plane) => (
        <Button
          key={plane.id}
          role="tab"
          aria-selected={active === plane.id}
          aria-controls={`plane-panel-${plane.id}`}
          variant={active === plane.id ? 'primary' : 'secondary'}
          onClick={() => onChange(plane.id)}
        >
          {t(plane.labelKey)}
        </Button>
      ))}
    </div>
  )
}

function PlaneStat({
  title,
  value,
  detail,
  tone,
  onOpen,
  locale,
}: {
  title: string
  value: number
  detail: string
  tone: 'success' | 'warning'
  onOpen: () => void
  locale: string
}) {
  const { t } = useI18n()
  return (
    <Card>
      <CardHeader
        title={title}
        actions={
          <Button size="sm" variant="ghost" onClick={onOpen}>
            {t('planes.stat.open')}
          </Button>
        }
      />
      <CardBody className={styles.statBody}>
        <span className={styles.statValue}>{compact(value, locale)}</span>
        <span className={styles.muted}>{detail}</span>
        <Badge tone={tone}>
          {value > 0 ? t('planes.stat.observed') : t('planes.stat.waiting')}
        </Badge>
      </CardBody>
    </Card>
  )
}

function BGPPanel({
  events,
  eventsLoading,
  eventsError,
  isLoading,
  isError,
  nodes,
  routingEdges,
  coverage,
}: {
  events: BgpEvent[]
  eventsLoading: boolean
  eventsError: boolean
  isLoading: boolean
  isError: boolean
  nodes: TopoNode[]
  routingEdges: TopoEdge[]
  coverage: number
}) {
  const { locale, t } = useI18n()
  const rows = routingEdges.map((edge, index) => ({
    ...edge,
    id: `${edge.from}-${edge.to}-${index}`,
  }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      key: 'origin',
      header: t('planes.bgp.column.origin'),
      render: (e) => labelFor(nodes, e.from),
    },
    { key: 'prefix', header: t('planes.bgp.column.prefix'), render: (e) => labelFor(nodes, e.to) },
    {
      key: 'kind',
      header: t('planes.column.source'),
      render: () => <Badge tone="info">{t('planes.badge.routing')}</Badge>,
    },
  ]
  return (
    <section id="plane-panel-bgp" role="tabpanel" className={styles.panelGrid}>
      <BGPEventsCard events={events} isLoading={eventsLoading} isError={eventsError} />
      <BGPVisibilityPanel />
      <BMPSessionHistory />
      <Card>
        <CardHeader
          title={t('planes.bgp.card.title')}
          description={t('planes.bgp.card.description')}
        />
        <CardBody>
          {isLoading ? (
            <LoadingState label={t('planes.bgp.loading')} />
          ) : isError ? (
            <ErrorState description={t('planes.bgp.error')} />
          ) : rows.length > 0 ? (
            <div className={styles.visualStack}>
              <BgpAsPathView nodes={nodes} routingEdges={routingEdges} />
              <Table
                caption={t('planes.bgp.table.caption')}
                columns={columns}
                rows={rows}
                rowKey={(r) => r.id}
              />
            </div>
          ) : (
            <Table
              caption={t('planes.bgp.table.caption')}
              columns={columns}
              rows={rows}
              rowKey={(r) => r.id}
              empty={
                <EmptyState
                  title={t('planes.bgp.empty.title')}
                  description={t('planes.bgp.empty.description')}
                  preview={<PlanesPreview />}
                />
              }
            />
          )}
        </CardBody>
      </Card>
      <PlaneSummary
        title={t('planes.bgp.summary.title')}
        items={[
          [t('planes.bgp.summary.edges'), compact(coverage, locale)],
          [t('planes.bgp.summary.prefixes'), compact(nodesOf(nodes, 'prefix').length, locale)],
          [t('planes.bgp.summary.systems'), compact(nodesOf(nodes, 'as').length, locale)],
        ]}
      />
    </section>
  )
}

// BGP_EVENT_KINDS maps the read model's kinds to their labels; an unknown kind
// shows as-is rather than disappearing.
const BGP_EVENT_KINDS: Record<string, MessageKey> = {
  'bgp.possible_hijack': 'planes.bgp.events.kind.possibleHijack',
  'bgp.possible_leak': 'planes.bgp.events.kind.possibleLeak',
  'bgp.origin_change': 'planes.bgp.events.kind.originChange',
  'bgp.rpki_invalid': 'planes.bgp.events.kind.rpkiInvalid',
}

const BGP_RPKI_STATUS: Record<string, MessageKey> = {
  RPKI_STATUS_VALID: 'planes.bgp.events.rpki.valid',
  RPKI_STATUS_INVALID: 'planes.bgp.events.rpki.invalid',
  RPKI_STATUS_NOT_FOUND: 'planes.bgp.events.rpki.notFound',
}

function bgpEventTone(severity: string) {
  return severity === 'critical' ? 'danger' : severity === 'warning' ? 'warning' : 'neutral'
}

function asnList(raw: string | undefined, format: (asn: string) => string) {
  const asns = (raw ?? '')
    .split(',')
    .map((a) => a.trim())
    .filter((a) => a !== '' && a !== '0')
  return asns.length > 0 ? asns.map(format).join(', ') : undefined
}

// BGPEventsCard is the plane's answer to "us or the internet?": the routing
// anomalies (hijacks, leaks, origin changes, RPKI-invalid announcements) seen
// for the tenant's own prefixes, from GET /v1/bgp/events (DPR-293). They are
// signals for a person to act on; probectl never touches routing.
function BGPEventsCard({
  events,
  isLoading,
  isError,
}: {
  events: BgpEvent[]
  isLoading: boolean
  isError: boolean
}) {
  const { t } = useI18n()
  const asn = (a: string) => t('planes.bgp.events.asn', { asn: a })
  const none = t('planes.bgp.events.notSet')
  const rows = events.map((e, index) => ({ ...e, rowID: `${e.id}-${index}` }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      key: 'kind',
      header: t('planes.bgp.events.column.detection'),
      render: (e) => (
        <Badge tone={bgpEventTone(e.severity)}>
          {BGP_EVENT_KINDS[e.kind] ? t(BGP_EVENT_KINDS[e.kind]) : e.kind}
        </Badge>
      ),
    },
    {
      key: 'prefix',
      header: t('planes.bgp.column.prefix'),
      render: (e) => <strong>{e.prefix || e.target}</strong>,
    },
    {
      key: 'origin',
      header: t('planes.bgp.events.column.origin'),
      render: (e) => {
        const now = asnList(e.attributes?.new_origin_asn, asn) ?? none
        const before = asnList(e.attributes?.old_origin_asn, asn)
        return before ? t('planes.bgp.events.originChanged', { before, now }) : now
      },
    },
    {
      key: 'expected',
      header: t('planes.bgp.events.column.expected'),
      render: (e) => asnList(e.attributes?.expected_origins, asn) ?? none,
    },
    {
      key: 'path',
      header: t('planes.bgp.events.column.path'),
      render: (e) => e.attributes?.new_as_path?.split(',').join(' ') || none,
    },
    {
      key: 'source',
      header: t('planes.bgp.events.column.source'),
      render: (e) => e.attributes?.collector || none,
    },
    {
      key: 'rpki',
      header: t('planes.bgp.events.column.rpki'),
      render: (e) => {
        const key = BGP_RPKI_STATUS[e.attributes?.rpki_status ?? '']
        return key ? t(key) : t('planes.bgp.events.rpki.unknown')
      },
    },
    {
      key: 'when',
      header: t('planes.bgp.events.column.when'),
      render: (e) => <DateTime value={e.occurred_at} />,
    },
  ]
  return (
    <Card>
      <CardHeader
        title={t('planes.bgp.events.title')}
        description={t('planes.bgp.events.description')}
      />
      <CardBody>
        {isLoading ? (
          <LoadingState label={t('planes.bgp.events.loading')} />
        ) : isError ? (
          <ErrorState description={t('planes.bgp.events.error')} />
        ) : (
          <Table
            caption={t('planes.bgp.events.caption')}
            columns={columns}
            rows={rows}
            rowKey={(r) => r.rowID}
            empty={
              <EmptyState
                title={t('planes.bgp.events.empty.title')}
                description={t('planes.bgp.events.empty.description')}
              />
            }
          />
        )}
      </CardBody>
    </Card>
  )
}

function FlowPanel({
  flowBy,
  onFlowBy,
  filters,
  onFilters,
  topTalkers,
  anomalies,
  latestCapacity,
}: {
  flowBy: FlowGroupBy
  onFlowBy: (value: FlowGroupBy) => void
  filters: FlowFilter[]
  onFilters: (filters: FlowFilter[]) => void
  topTalkers: ReturnType<typeof useFlowTop>
  anomalies: ReturnType<typeof useFlowAnomalies>
  latestCapacity?: { bps: number; pps: number; exporter: string; iface: number; ts: string }
}) {
  const { locale, t } = useI18n()
  const topRows = topTalkers.data?.items ?? []
  const seriesPoints = topTalkers.data?.series ?? []
  const seriesRows = topRows.slice(0, topTalkers.data?.series_limit ?? 6)
  const seriesTimestamps = [...new Set(seriesPoints.map((point) => point.ts))].sort()
  const chartSeries = seriesRows.map((row) => {
    const values = new Map(
      seriesPoints
        .filter((point) => point.key === row.key && (point.detail ?? '') === (row.detail ?? ''))
        .map((point) => [point.ts, point.bytes]),
    )
    return {
      label: row.detail ? `${row.key} → ${row.detail}` : row.key,
      values: seriesTimestamps.map((timestamp) => values.get(timestamp) ?? null),
    }
  })
  const filtersFor = (row: FlowTopRow) => {
    const next = flowFiltersForRow(flowBy, row)
    const merged = [...filters]
    for (const filter of next) {
      if (
        !merged.some(
          (existing) => existing.field === filter.field && existing.value === filter.value,
        )
      ) {
        merged.push(filter)
      }
    }
    return merged
  }
  const narrow = (row: FlowTopRow) => {
    onFilters(filtersFor(row))
  }
  const inspectExporters = (row: FlowTopRow) => {
    onFilters(filtersFor(row))
    onFlowBy('exporter')
  }
  const observation = (row: FlowTopRow) => {
    const count = row.exporter_count ?? 0
    const contributor = row.detail ? `${row.key} → ${row.detail}` : row.key
    const label =
      count === 0
        ? t('planes.flow.observation.unavailable')
        : count === 1
          ? t('planes.flow.observation.one')
          : t('planes.flow.observation.many', { count })
    const canInspect = count > 0 && flowBy !== 'exporter'
    return (
      <div
        className={styles.observationEvidence}
        data-flow-observation-evidence
        data-flow-known-observers={count > 0 ? 'true' : 'false'}
      >
        <Badge tone={count > 1 ? 'info' : 'neutral'}>{label}</Badge>
        {canInspect ? (
          <Button
            variant="ghost"
            size="sm"
            className={styles.observationAction}
            onClick={() => inspectExporters(row)}
            aria-label={
              count === 1
                ? t('planes.flow.observation.viewLabel.one', { value: contributor })
                : t('planes.flow.observation.viewLabel.many', { count, value: contributor })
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
  const topColumns: Column<NonNullable<typeof topTalkers.data>['items'][number]>[] = [
    {
      key: 'key',
      header: t('planes.flow.column.contributor'),
      render: (r) => (
        <Button
          variant="ghost"
          size="sm"
          className={styles.contributorButton}
          onClick={() => narrow(r)}
          aria-label={t('planes.flow.filter.narrow', {
            value: r.detail ? `${r.key} → ${r.detail}` : r.key,
          })}
        >
          <span>
            <strong>{r.key}</strong>
            {r.detail ? <div className={styles.muted}>{r.detail}</div> : null}
          </span>
        </Button>
      ),
    },
    {
      key: 'bytes',
      header: t('planes.flow.column.bytes'),
      numeric: true,
      render: (r) => bytes(r.bytes, locale),
    },
    {
      key: 'packets',
      header: t('planes.flow.column.packets'),
      numeric: true,
      render: (r) => compact(r.packets, locale),
    },
    {
      key: 'flows',
      header: t('planes.flow.column.flows'),
      numeric: true,
      render: (r) => compact(r.flows, locale),
    },
    {
      key: 'observation',
      header: t('planes.flow.column.observation'),
      render: observation,
    },
  ]
  const anomalyColumns: Column<NonNullable<typeof anomalies.data>['items'][number]>[] = [
    {
      key: 'exporter',
      header: t('planes.flow.column.exporter'),
      render: (a) => a.exporter || t('planes.value.any'),
    },
    { key: 'iface', header: t('planes.flow.column.iface'), numeric: true, render: (a) => a.iface },
    {
      key: 'current',
      header: t('planes.flow.column.current'),
      numeric: true,
      render: (a) => rate(a.current_bps, locale),
    },
    {
      key: 'baseline',
      header: t('planes.flow.column.baseline'),
      numeric: true,
      render: (a) => rate(a.baseline_bps, locale),
    },
    {
      key: 'sigma',
      header: t('planes.flow.column.sigma'),
      numeric: true,
      render: (a) => formatDecimal(a.sigma, locale, { maximumFractionDigits: 1 }),
    },
    {
      key: 'model',
      header: t('planes.flow.column.model'),
      render: (a) => a.model || t('planes.value.local'),
    },
  ]
  return (
    <section id="plane-panel-flow" role="tabpanel" className={styles.panelGrid}>
      <div className={styles.stack}>
        <FlowIngestQualityCard />
        <Card>
          <CardHeader
            title={t('planes.flow.top.title')}
            description={t('planes.flow.top.description')}
            actions={
              <Select
                label={t('planes.flow.group.label')}
                value={flowBy}
                onChange={(e) => onFlowBy(e.target.value as FlowGroupBy)}
                options={[
                  { value: 'src', label: t('planes.flow.group.src') },
                  { value: 'dst', label: t('planes.flow.group.dst') },
                  { value: 'pair', label: t('planes.flow.group.pair') },
                  { value: 'src_asn', label: t('planes.flow.group.srcAsn') },
                  { value: 'dst_asn', label: t('planes.flow.group.dstAsn') },
                  { value: 'as_name', label: t('planes.flow.group.asName') },
                  { value: 'src_country', label: t('planes.flow.group.srcCountry') },
                  { value: 'dst_country', label: t('planes.flow.group.dstCountry') },
                  { value: 'port', label: t('planes.flow.group.port') },
                  { value: 'protocol', label: t('planes.flow.group.protocol') },
                  { value: 'exporter', label: t('planes.flow.group.exporter') },
                ]}
              />
            }
          />
          <CardBody>
            <div className={styles.filterBar} aria-label={t('planes.flow.filter.active')}>
              <span className={styles.muted}>{t('planes.flow.filter.active')}</span>
              {filters.length === 0 ? (
                <span className={styles.muted}>{t('planes.flow.filter.none')}</span>
              ) : (
                filters.map((filter, index) => (
                  <Button
                    key={`${filter.field}-${filter.value}`}
                    size="sm"
                    variant="secondary"
                    className={styles.filterChip}
                    aria-label={t('planes.flow.filter.remove', {
                      field: filter.field,
                      value: filter.value,
                    })}
                    onClick={() => onFilters(filters.filter((_, candidate) => candidate !== index))}
                  >
                    <span>{filter.field}</span>
                    <strong>{filter.value}</strong>
                    <span aria-hidden="true">×</span>
                  </Button>
                ))
              )}
              {filters.length > 0 ? (
                <Button size="sm" variant="ghost" onClick={() => onFilters([])}>
                  {t('planes.flow.filter.clear')}
                </Button>
              ) : null}
            </div>
            {topTalkers.isLoading ? (
              <LoadingState label={t('planes.flow.top.loading')} />
            ) : topTalkers.isError ? (
              <ErrorState description={t('planes.flow.top.error')} />
            ) : topRows.length > 0 ? (
              <div className={styles.visualStack}>
                {seriesTimestamps.length > 0 && chartSeries.length > 0 ? (
                  <TimeSeries
                    timestamps={seriesTimestamps}
                    series={chartSeries}
                    label={t('planes.flow.series.label')}
                    formatValue={(value) => bytes(value, locale)}
                  />
                ) : null}
                <FlowSankeyView rows={topRows} />
                <div className={styles.flowTalkersDesktop} data-flow-top-desktop>
                  <Table
                    caption={t('planes.flow.top.caption')}
                    columns={topColumns}
                    rows={topRows}
                    rowKey={(r) => `${r.key}-${r.detail ?? ''}`}
                  />
                </div>
                <ul
                  className={styles.flowTalkersMobile}
                  aria-label={t('planes.flow.top.caption')}
                  data-flow-top-mobile
                >
                  {topRows.map((row) => (
                    <li
                      key={`${row.key}-${row.detail ?? ''}`}
                      className={styles.flowTalkerRecord}
                      data-flow-top-mobile-record
                    >
                      <div className={styles.flowTalkerHeader}>
                        <Button
                          variant="ghost"
                          size="sm"
                          className={`${styles.contributorButton} ${styles.flowTalkerContributor}`}
                          onClick={() => narrow(row)}
                          aria-label={t('planes.flow.filter.narrow', {
                            value: row.detail ? `${row.key} → ${row.detail}` : row.key,
                          })}
                          data-flow-top-field="contributor"
                        >
                          <span>
                            <strong>{row.key}</strong>
                            {row.detail ? <span className={styles.muted}>{row.detail}</span> : null}
                          </span>
                        </Button>
                        <span data-flow-top-field="observation">{observation(row)}</span>
                      </div>
                      <dl className={styles.flowTalkerFacts}>
                        <div data-flow-top-field="bytes">
                          <dt>{t('planes.flow.column.bytes')}</dt>
                          <dd>{bytes(row.bytes, locale)}</dd>
                        </div>
                        <div data-flow-top-field="packets">
                          <dt>{t('planes.flow.column.packets')}</dt>
                          <dd>{compact(row.packets, locale)}</dd>
                        </div>
                        <div data-flow-top-field="flows">
                          <dt>{t('planes.flow.column.flows')}</dt>
                          <dd>{compact(row.flows, locale)}</dd>
                        </div>
                      </dl>
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <Table
                caption={t('planes.flow.top.caption')}
                columns={topColumns}
                rows={topRows}
                rowKey={(r) => `${r.key}-${r.detail ?? ''}`}
                empty={
                  <EmptyState
                    title={t('planes.flow.top.empty.title')}
                    description={t('planes.flow.top.empty.description')}
                    preview={<PlanesPreview />}
                  />
                }
              />
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title={t('planes.flow.anomalies.title')} />
          <CardBody>
            {anomalies.isLoading ? (
              <LoadingState label={t('planes.flow.anomalies.loading')} />
            ) : anomalies.isError ? (
              <ErrorState description={t('planes.flow.anomalies.error')} />
            ) : (
              <Table
                caption={t('planes.flow.anomalies.caption')}
                columns={anomalyColumns}
                rows={anomalies.data?.items ?? []}
                rowKey={(a) => `${a.exporter}-${a.iface}-${a.ts}`}
                empty={
                  <EmptyState
                    title={t('planes.flow.anomalies.empty.title')}
                    description={t('planes.flow.anomalies.empty.description')}
                    preview={<PlanesPreview />}
                  />
                }
              />
            )}
          </CardBody>
        </Card>
      </div>
      <PlaneSummary
        title={t('planes.flow.summary.title')}
        items={[
          [t('planes.flow.summary.throughput'), rate(latestCapacity?.bps, locale)],
          [
            t('planes.flow.summary.packets'),
            latestCapacity
              ? formatDecimal(latestCapacity.pps, locale, { maximumFractionDigits: 1 })
              : formatInteger(0, locale),
          ],
          [t('planes.flow.column.exporter'), latestCapacity?.exporter || t('planes.value.none')],
          [
            t('planes.flow.summary.interface'),
            latestCapacity ? String(latestCapacity.iface) : t('planes.value.none'),
          ],
        ]}
        footer={latestCapacity ? <DateTime value={latestCapacity.ts} /> : undefined}
      />
    </section>
  )
}

function flowFiltersForRow(by: FlowGroupBy, row: FlowTopRow): FlowFilter[] {
  if (by === 'pair') {
    return [
      { field: 'src', value: row.key },
      { field: 'dst', value: row.detail ?? '' },
    ].filter((filter) => filter.value !== '') as FlowFilter[]
  }
  if (by === 'as_name') {
    return [{ field: 'group_as_name', value: row.key }]
  }
  if (by === 'port') {
    return [{ field: 'group_port', value: row.key }]
  }
  return [{ field: by, value: row.key }]
}

function DevicePanel({
  isLoading,
  isError,
  nodes,
  deviceEdges,
  physicalEdges,
  deviceNodes,
  endpoints,
  collectorRunning,
  syslog,
  configs,
  comparisonConfigs,
  neighbors,
  neighborsRunning,
  neighborsTruncated,
  neighborRetentionHours,
  neighborsLoading,
  neighborsError,
  opsLoading,
  opsError,
  comparisonLoading,
  comparisonError,
  requestedConfigID,
  requestedPreviousConfigID,
  onRequestConfig,
  onCloseConfig,
  returnHref,
}: {
  isLoading: boolean
  isError: boolean
  nodes: TopoNode[]
  deviceEdges: TopoEdge[]
  physicalEdges: TopoEdge[]
  deviceNodes: TopoNode[]
  endpoints: EndpointView[]
  collectorRunning?: boolean
  syslog: DeviceSyslogEvent[]
  configs: DeviceConfigVersion[]
  comparisonConfigs: DeviceConfigVersion[]
  neighbors: DeviceNeighborEvidence[]
  neighborsRunning?: boolean
  neighborsTruncated?: boolean
  neighborRetentionHours?: number
  neighborsLoading: boolean
  neighborsError: boolean
  opsLoading: boolean
  opsError: boolean
  comparisonLoading: boolean
  comparisonError: boolean
  requestedConfigID?: string
  requestedPreviousConfigID?: string
  onRequestConfig: (currentID: string, previousID: string) => void
  onCloseConfig: () => void
  returnHref?: string
}) {
  const { locale, t } = useI18n()
  const configComparisonTriggerRef = useRef<HTMLButtonElement | null>(null)
  const configComparison = useMemo<ConfigComparison | null>(() => {
    const current = comparisonConfigs.find((config) => config.id === requestedConfigID)
    if (!current) return null
    const previous = findPreviousConfig(comparisonConfigs, current)
    if (requestedPreviousConfigID && previous?.id !== requestedPreviousConfigID) return null
    return previous ? { current, previous } : null
  }, [comparisonConfigs, requestedConfigID, requestedPreviousConfigID])
  useEffect(() => {
    if (!requestedConfigID || comparisonLoading || comparisonError || configComparison) return
    onCloseConfig()
  }, [comparisonError, comparisonLoading, configComparison, onCloseConfig, requestedConfigID])
  const configComparisonControl = (config: DeviceConfigVersion) => {
    const previous = findPreviousConfig(configs, config)
    if (!config.drifted) {
      return <span className={styles.muted}>{t('planes.device.config.compare.noChange')}</span>
    }
    if (!previous) {
      return <span className={styles.muted}>{t('planes.device.config.compare.unavailable')}</span>
    }
    return (
      <Button
        size="sm"
        variant="secondary"
        className={styles.configVersionCompareButton}
        aria-haspopup="dialog"
        // DPR-167: a stable key so focus can be restored to this button even if
        // the row it lives in re-rendered while the dialog was open. A data
        // attribute, not an id: the responsive layout renders this button twice
        // — once in the desktop table, once in the mobile card — and duplicate
        // ids on active elements are themselves an accessibility violation.
        data-focus-key={`config-compare-${config.id}`}
        aria-expanded={configComparison?.current.id === config.id}
        aria-label={t('planes.device.config.compare.actionLabel', {
          device: config.device,
          before: previous.version,
          after: config.version,
        })}
        onClick={(event) => {
          configComparisonTriggerRef.current = event.currentTarget
          onRequestConfig(config.id, previous.id)
        }}
      >
        {t('planes.device.config.compare.action')}
      </Button>
    )
  }
  const deviceColumns: Column<TopoNode>[] = [
    {
      key: 'device',
      header: t('planes.device.column.device'),
      render: (n) => <strong>{n.label}</strong>,
    },
    { key: 'id', header: t('planes.device.column.graphId'), render: (n) => <code>{n.id}</code> },
  ]
  const endpointColumns: Column<EndpointView>[] = [
    {
      key: 'agent',
      header: t('planes.device.column.endpointAgent'),
      render: (e) => e.agent_name || e.agent_id,
    },
    {
      key: 'status',
      header: t('planes.device.column.state'),
      render: (e) => (
        <Badge tone={e.slow ? 'warning' : 'success'}>
          {e.slow ? t('planes.device.badge.impaired') : t('planes.device.badge.healthy')}
        </Badge>
      ),
    },
    {
      key: 'cause',
      header: t('planes.device.column.cause'),
      render: (e) => e.cause ?? t('planes.value.none'),
    },
    {
      key: 'seen',
      header: t('planes.device.column.lastSeen'),
      render: (e) => <DateTime value={e.last_seen_at} />,
    },
  ]
  const syslogColumns: Column<DeviceSyslogEvent>[] = [
    {
      key: 'device',
      header: t('planes.device.column.device'),
      render: (e) => <strong>{e.device}</strong>,
    },
    {
      key: 'severity',
      header: t('planes.device.column.severity'),
      render: (e) => <Badge tone={syslogTone(e.severity_text)}>{e.severity_text}</Badge>,
    },
    { key: 'message', header: t('planes.device.column.message'), render: (e) => e.message },
    {
      key: 'seen',
      header: t('planes.device.column.observed'),
      render: (e) => <DateTime value={e.observed_at} />,
    },
  ]
  const configColumns: Column<DeviceConfigVersion>[] = [
    {
      key: 'device',
      header: t('planes.device.column.device'),
      render: (c) => <strong>{c.device}</strong>,
    },
    { key: 'version', header: t('planes.device.column.version'), render: (c) => String(c.version) },
    {
      key: 'binding',
      header: 'Device association',
      render: (c) => <ConfigArchiveBinding config={c} />,
    },
    {
      key: 'drift',
      header: t('planes.device.column.drift'),
      render: (c) => (
        <Badge tone={c.drifted ? 'warning' : 'success'}>
          {c.drifted ? t('planes.device.badge.changed') : t('planes.device.badge.baseline')}
        </Badge>
      ),
    },
    {
      key: 'hash',
      header: t('planes.device.column.hash'),
      render: (c) => <code>{c.content_hash.slice(0, 12)}</code>,
    },
    {
      key: 'archived',
      header: t('planes.device.column.archived'),
      render: (c) => <DateTime value={c.archived_at} />,
    },
    {
      key: 'comparison',
      header: t('planes.device.column.comparison'),
      render: (config) => (
        <div className={styles.configDiffSummary}>
          {configComparisonControl(config)}
          <DeviceConfigPolicyAction config={config} />
        </div>
      ),
    },
  ]
  const neighborColumns: Column<DeviceNeighborEvidence>[] = [
    {
      key: 'local',
      header: t('planes.device.column.localPort'),
      render: (n) => (
        <span>
          <strong>{n.local_device_name || n.local_device_address}</strong>
          <div className={styles.muted}>{n.local_port_id}</div>
        </span>
      ),
    },
    {
      key: 'remote',
      header: t('planes.device.column.remotePort'),
      render: (n) => (
        <span>
          <strong>
            {n.remote_device_name || n.remote_management_address || n.remote_chassis_id}
          </strong>
          <div className={styles.muted}>{n.remote_port_id}</div>
        </span>
      ),
    },
    {
      key: 'protocol',
      header: t('planes.device.column.protocol'),
      render: (n) => <Badge tone="info">{n.protocol.toUpperCase()}</Badge>,
    },
    {
      key: 'confidence',
      header: t('planes.device.column.confidence'),
      numeric: true,
      render: (n) => `${formatDecimal(n.confidence * 100, locale, { maximumFractionDigits: 0 })}%`,
    },
    {
      key: 'freshness',
      header: t('planes.device.column.freshness'),
      render: (n) => (
        <Badge tone={n.freshness === 'current' ? 'success' : 'warning'}>
          {t(
            n.freshness === 'current'
              ? 'planes.device.neighbors.freshness.current'
              : n.freshness === 'stale'
                ? 'planes.device.neighbors.freshness.stale'
                : 'planes.device.neighbors.freshness.future',
          )}
        </Badge>
      ),
    },
    {
      key: 'observed',
      header: t('planes.device.column.observed'),
      render: (n) => <DateTime value={n.observed_at} />,
    },
  ]
  return (
    <section id="plane-panel-device" role="tabpanel" className={styles.panelGrid}>
      {/* What people open this page for comes first: is everything up, and which
          interface is busy or failing. The wide tables take the whole width, so
          a device name or a reading is not squeezed into a column. */}
      <div className={cn(styles.stack, styles.fullRow)}>
        <DevicesCard />
        <InterfacesCard />
        <DeviceDiscoveryCard />
      </div>
      <div className={styles.stack}>
        <IdentityConflictsCard surface="device" />
        <DeviceCollectionOutcomesCard />
        <Card>
          <CardHeader
            title={t('planes.device.devices.title')}
            description={t('planes.device.devices.description')}
          />
          <CardBody>
            {isLoading ? (
              <LoadingState label={t('planes.device.devices.loading')} />
            ) : isError ? (
              <ErrorState description={t('planes.device.devices.error')} />
            ) : (
              <Table
                caption={t('planes.device.devices.caption')}
                columns={deviceColumns}
                rows={deviceNodes}
                rowKey={(n) => n.id}
                empty={
                  <EmptyState
                    title={t('planes.device.devices.empty.title')}
                    description={t('planes.device.devices.empty.description')}
                    preview={<PlanesPreview />}
                  />
                }
              />
            )}
          </CardBody>
        </Card>
      </div>
      <PlaneSummary
        title={t('planes.device.summary.title')}
        items={[
          [t('planes.device.summary.nodes'), compact(deviceNodes.length, locale)],
          [t('planes.device.summary.links'), compact(deviceEdges.length, locale)],
          [t('planes.device.summary.physicalLinks'), compact(physicalEdges.length, locale)],
          [t('planes.device.summary.endpointAgents'), compact(endpoints.length, locale)],
          [
            t('planes.device.summary.collector'),
            collectorRunning === false ? t('planes.value.off') : t('planes.value.on'),
          ],
        ]}
        footer={
          deviceEdges.length > 0
            ? t('planes.device.summary.linked', { label: labelFor(nodes, deviceEdges[0].from) })
            : undefined
        }
      />
      <div className={cn(styles.stack, styles.fullRow)}>
        <DeviceMetricsCard />
        <DevicePhysicalInventoryCard />
        <DeviceSyslogPatternsCard />
        <Card>
          <CardHeader title={t('planes.device.endpoints.title')} />
          <CardBody>
            <Table
              caption={t('planes.device.endpoints.caption')}
              columns={endpointColumns}
              rows={endpoints}
              rowKey={(e) => e.agent_id}
              empty={
                <EmptyState
                  title={t('planes.device.endpoints.empty.title')}
                  description={t('planes.device.endpoints.empty.description')}
                  preview={<PlanesPreview />}
                />
              }
            />
          </CardBody>
        </Card>
        <Card>
          <CardHeader
            title={t('planes.device.neighbors.title')}
            description={t('planes.device.neighbors.description')}
            actions={
              neighborsTruncated ? (
                <Badge tone="warning">{t('planes.device.neighbors.truncated')}</Badge>
              ) : null
            }
          />
          <CardBody>
            {neighborsLoading ? (
              <LoadingState label={t('planes.device.neighbors.loading')} />
            ) : neighborsError ? (
              <ErrorState description={t('planes.device.neighbors.error')} />
            ) : neighborsRunning === false ? (
              <EmptyState
                title={t('planes.device.neighbors.unavailable.title')}
                description={t('planes.device.neighbors.unavailable.description')}
              />
            ) : (
              <Table
                caption={t('planes.device.neighbors.caption')}
                columns={neighborColumns}
                rows={neighbors}
                rowKey={(n) => n.id}
                empty={
                  <EmptyState
                    title={t('planes.device.neighbors.empty.title')}
                    description={t('planes.device.neighbors.empty.description')}
                    preview={<PlanesPreview />}
                  />
                }
              />
            )}
            {neighborRetentionHours ? (
              <p className={styles.muted}>
                {t('planes.device.neighbors.retention', { hours: neighborRetentionHours })}
              </p>
            ) : null}
          </CardBody>
        </Card>
        <DeviceTrapsCard />
        <Card>
          <CardHeader title={t('planes.device.syslog.title')} />
          <CardBody>
            {opsLoading ? (
              <LoadingState label={t('planes.device.ops.loading')} />
            ) : opsError ? (
              <ErrorState description={t('planes.device.ops.error')} />
            ) : (
              <Table
                caption={t('planes.device.syslog.caption')}
                columns={syslogColumns}
                rows={syslog}
                rowKey={(e) => e.id}
                empty={
                  <EmptyState
                    title={t('planes.device.syslog.empty.title')}
                    description={t('planes.device.syslog.empty.description')}
                    preview={<PlanesPreview />}
                  />
                }
              />
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader
            title={t('planes.device.config.title')}
            description={t('planes.device.config.description')}
          />
          <CardBody>
            {opsLoading ? (
              <LoadingState label={t('planes.device.config.loading')} />
            ) : opsError ? (
              <ErrorState description={t('planes.device.config.error')} />
            ) : configs.length > 0 ? (
              <>
                <div className={styles.configVersionsDesktop} data-config-versions-desktop>
                  <Table
                    caption={t('planes.device.config.caption')}
                    columns={configColumns}
                    rows={configs}
                    rowKey={(c) => c.id}
                  />
                </div>
                <ul
                  className={styles.configVersionsMobile}
                  aria-label={t('planes.device.config.caption')}
                  data-config-versions-mobile
                >
                  {configs.map((config) => (
                    <li
                      key={config.id}
                      className={styles.configVersionRecord}
                      data-config-version-mobile-record
                    >
                      <div className={styles.configVersionHeader}>
                        <strong>{config.device}</strong>
                        <Badge tone={config.drifted ? 'warning' : 'success'}>
                          {config.drifted
                            ? t('planes.device.badge.changed')
                            : t('planes.device.badge.baseline')}
                        </Badge>
                      </div>
                      <dl className={styles.configVersionFacts}>
                        <div className={styles.configVersionWideFact}>
                          <dt>Device association</dt>
                          <dd>
                            <ConfigArchiveBinding config={config} />
                          </dd>
                        </div>
                        <div>
                          <dt>{t('planes.device.column.version')}</dt>
                          <dd>{config.version}</dd>
                        </div>
                        <div>
                          <dt>{t('planes.device.column.hash')}</dt>
                          <dd>
                            <code dir="ltr">{config.content_hash.slice(0, 12)}</code>
                          </dd>
                        </div>
                        <div className={styles.configVersionWideFact}>
                          <dt>{t('planes.device.column.archived')}</dt>
                          <dd>
                            <DateTime value={config.archived_at} />
                          </dd>
                        </div>
                      </dl>
                      <div className={styles.configVersionAction}>
                        {configComparisonControl(config)}
                        <DeviceConfigPolicyAction config={config} />
                      </div>
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <Table
                caption={t('planes.device.config.caption')}
                columns={configColumns}
                rows={configs}
                rowKey={(c) => c.id}
                empty={
                  <EmptyState
                    title={t('planes.device.config.empty.title')}
                    description={t('planes.device.config.empty.description')}
                    preview={<PlanesPreview />}
                  />
                }
              />
            )}
            {requestedConfigID && comparisonLoading ? (
              <LoadingState label={t('planes.device.config.loading')} />
            ) : requestedConfigID && comparisonError ? (
              <ErrorState description={t('planes.device.config.error')} />
            ) : configComparison ? (
              <ConfigDiffDialog
                comparison={configComparison}
                onClose={onCloseConfig}
                returnHref={returnHref}
                returnFocusRef={configComparisonTriggerRef}
              />
            ) : null}
          </CardBody>
        </Card>
      </div>
    </section>
  )
}

function syslogTone(severity: string) {
  return ['emergency', 'alert', 'critical', 'error'].includes(severity)
    ? 'danger'
    : severity === 'warning'
      ? 'warning'
      : 'neutral'
}

function EBPFPanel({
  isLoading,
  isError,
  nodes,
  flowEdges,
  serviceNodes,
}: {
  isLoading: boolean
  isError: boolean
  nodes: TopoNode[]
  flowEdges: TopoEdge[]
  serviceNodes: TopoNode[]
}) {
  const { locale, t } = useI18n()
  const rows = flowEdges.map((edge, index) => ({ ...edge, id: `${edge.from}-${edge.to}-${index}` }))
  const columns: Column<(typeof rows)[number]>[] = [
    { key: 'src', header: t('planes.ebpf.column.source'), render: (e) => labelFor(nodes, e.from) },
    {
      key: 'dst',
      header: t('planes.ebpf.column.destination'),
      render: (e) => labelFor(nodes, e.to),
    },
    {
      key: 'l7',
      header: t('planes.ebpf.column.l7'),
      render: (e) => e.label || t('planes.ebpf.value.l4'),
    },
  ]
  const protocols = new Set(flowEdges.map((e) => e.label).filter(Boolean))
  return (
    <section id="plane-panel-ebpf" role="tabpanel" className={styles.panelGrid}>
      <Card>
        <CardHeader
          title={t('planes.ebpf.card.title')}
          description={t('planes.ebpf.card.description')}
        />
        <CardBody>
          {isLoading ? (
            <LoadingState label={t('planes.ebpf.loading')} />
          ) : isError ? (
            <ErrorState description={t('planes.ebpf.error')} />
          ) : (
            <Table
              caption={t('planes.ebpf.table.caption')}
              columns={columns}
              rows={rows}
              rowKey={(r) => r.id}
              empty={
                <EmptyState
                  title={t('planes.ebpf.empty.title')}
                  description={t('planes.ebpf.empty.description')}
                  preview={<PlanesPreview />}
                />
              }
            />
          )}
        </CardBody>
      </Card>
      <PlaneSummary
        title={t('planes.ebpf.summary.title')}
        items={[
          [t('planes.ebpf.summary.nodes'), compact(serviceNodes.length, locale)],
          [t('planes.ebpf.summary.edges'), compact(flowEdges.length, locale)],
          [t('planes.ebpf.summary.protocols'), compact(protocols.size, locale)],
        ]}
      />
    </section>
  )
}

function PlaneSummary({
  title,
  items,
  footer,
}: {
  title: string
  items: Array<[string, string]>
  footer?: ReactNode
}) {
  return (
    <Card>
      <CardHeader title={title} />
      <CardBody>
        <dl className={styles.kv}>
          {items.map(([k, v]) => (
            <Fragment key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </Fragment>
          ))}
        </dl>
        {footer ? <p className={styles.muted}>{footer}</p> : null}
      </CardBody>
    </Card>
  )
}
