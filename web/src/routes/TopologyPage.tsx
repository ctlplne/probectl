// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import styles from './topology.module.css'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Select,
  Table,
  TopologyPreview,
  type Column,
} from '../components'
import {
  topologyWhatIfExportHref,
  useA2AMeshTopology,
  useTopology,
  useWhatIf,
  type TopoEdge,
  type TopoNode,
  type TopologyResponse,
  type WhatIfImpact,
} from '../api/topology'
import type { A2AMeshEdge } from '../api/sdk.gen'
import { useIncident } from '../api/incidents'
import {
  edgePath,
  layoutTopology,
  T_HEADER,
  T_NODE_H,
  T_NODE_W,
  type TopoLayout,
} from '../viz/topoLayout'
import { FilterBar, SavedViews } from './listControls'
import { filterValue } from './urlFilters'
import { parsePivotContext, replacePivotContext, type PivotContext } from './pivotContext'
import { ExplainView } from './ExplainView'
import { IdentityConflictsCard } from './IdentityConflictsCard'
import { TopologyAnswer } from './TopologyAnswer'
import { TopologyNothingKnown } from './TopologyNothingKnown'
import { TopologyTrafficWhatIf } from './TopologyTrafficWhatIf'
import { useAuth } from '../auth/useAuth'
import { useEntityContexts } from '../api/entities'
import { useI18n } from '../i18n/useI18n'

const TOPOLOGY_FILTER_DEFAULTS = {
  topo_q: '',
  topo_kind: 'all',
  topo_site: 'all',
  topo_tag: 'all',
}

/** TopologyPage (S43, PR1): the tenant's dependency graph — agents, hops,
 * devices, hosts, services, prefixes — with temporal time travel (?at) and
 * the what-if failure simulation. The functional view; PR2+ iterates layout/
 * drill-down/change-overlay polish (design-led, multi-PR). */
export function TopologyPage() {
  const { t } = useI18n()
  const { permissions, tenant, user } = useAuth()
  const [params, setParams] = useSearchParams()
  // A routing-context UUID is meaningful only in the tenant where it was
  // selected. Drop the URL selection on a live tenant switch, and suppress
  // the old canonical lookup in the first render before the URL is updated.
  const contextTenant = useRef(tenant.id)
  const contextFromPreviousTenant = contextTenant.current !== tenant.id
  useEffect(() => {
    if (!contextFromPreviousTenant) return
    if (!params.has('entity_context') && !params.has('include_kubernetes')) {
      // Keep the guard active until the router has committed the clean URL.
      contextTenant.current = tenant.id
      return
    }
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous)
        next.delete('entity_context')
        next.delete('include_kubernetes')
        return next
      },
      { replace: true },
    )
  }, [contextFromPreviousTenant, params, setParams, tenant.id])
  const parsedPivot = useMemo(() => parsePivotContext(params), [params])
  const pivotContext = parsedPivot.context
  const initialAt = topologyTime(params, pivotContext)
  const [at, setAt] = useState(initialAt) // '' = live
  const [timeInput, setTimeInput] = useState(toUTCDateTimeInput(initialAt))
  const contextID =
    !contextFromPreviousTenant && permissions.includes('entities.read')
      ? (params.get('entity_context') ?? '')
      : ''
  const includeKubernetes = Boolean(contextID) && params.get('include_kubernetes') === 'true'
  const includeCloud = params.get('include_cloud') === 'true'
  const contexts = useEntityContexts(tenant.id, permissions.includes('entities.read'))
  const contextOptions = useMemo(() => {
    const known = (contexts.data?.pages ?? []).flatMap((page) =>
      page.items.map((item) => ({
        value: item.context_id,
        label: `${item.site_label} / ${item.vrf_label}`,
      })),
    )
    if (contextID && !known.some((item) => item.value === contextID)) {
      known.unshift({
        value: contextID,
        label: t('entity.topology.selectedContext', { id: contextID }),
      })
    }
    return known
  }, [contexts.data, contextID, t])
  // Who has one network need not say which one a device is in.
  const trafficContextID =
    contextID ||
    (contextOptions.length === 1 && !contexts.hasNextPage ? contextOptions[0].value : '')
  const { data, isPending, isError } = useTopology(
    at || undefined,
    true,
    contextID,
    includeKubernetes,
    includeCloud,
  )
  const comparisonAt =
    at && pivotContext.from && pivotContext.from !== at ? pivotContext.from : undefined
  const comparison = useTopology(
    comparisonAt,
    Boolean(at),
    includeKubernetes ? contextID : '',
    includeKubernetes,
  )
  const linkedIncident = useIncident(pivotContext.incidentId)
  const whatIf = useWhatIf()
  const autoPreviewed = useRef('')
  const query = filterValue(params, 'topo_q', pivotContext.filters.topo_q ?? '')
  const kind = filterValue(params, 'topo_kind', pivotContext.filters.topo_kind ?? 'all')
  const site = filterValue(params, 'topo_site', pivotContext.filters.topo_site ?? 'all')
  const tag = filterValue(params, 'topo_tag', pivotContext.filters.topo_tag ?? 'all')

  const nodes = useMemo(() => data?.nodes ?? [], [data?.nodes])
  const nodeLabels = useMemo(() => new Map(nodes.map((node) => [node.id, node.label])), [nodes])
  const edges = useMemo(() => data?.edges ?? [], [data?.edges])
  const comparisonNodes = useMemo(() => comparison.data?.nodes ?? [], [comparison.data?.nodes])
  const kindOptions = useMemo(() => unique(nodes.map((node) => node.kind)), [nodes])
  const siteOptions = useMemo(() => unique(nodes.map((node) => node.site ?? '')), [nodes])
  const tagOptions = useMemo(() => unique(nodes.flatMap((node) => node.tags ?? [])), [nodes])
  const filteredNodes = useMemo(
    () => nodes.filter((node) => nodeMatches(node, { query, kind, site, tag })),
    [kind, nodes, query, site, tag],
  )
  const filteredNodeIDs = useMemo(
    () => new Set(filteredNodes.map((node) => node.id)),
    [filteredNodes],
  )
  const filteredEdges = useMemo(
    () => edges.filter((edge) => filteredNodeIDs.has(edge.from) && filteredNodeIDs.has(edge.to)),
    [edges, filteredNodeIDs],
  )
  const requestedNodeID =
    pivotContext.selection?.kind === 'entity' ? pivotContext.selection.id : undefined
  const selected = requestedNodeID
    ? (nodes.find((node) => node.id === requestedNodeID) ??
      comparisonNodes.find((node) => node.id === requestedNodeID) ??
      null)
    : null
  const layout = useMemo(
    () => layoutTopology(filteredNodes, filteredEdges),
    [filteredEdges, filteredNodes],
  )
  const impact = whatIf.data ?? null
  const impacted = useMemo(() => impactedNodeIDs(impact), [impact])
  const versionDiff = useMemo(
    () => (at && data && comparison.data ? diffTopology(comparison.data, data) : null),
    [at, comparison.data, data],
  )
  const currentFilters = useMemo(
    () => ({ topo_q: query, topo_kind: kind, topo_site: site, topo_tag: tag }),
    [kind, query, site, tag],
  )
  const setFilter = useCallback(
    (patch: Record<string, string>) =>
      setParams(topologySearchParams(params, pivotContext, { ...currentFilters, ...patch }), {
        replace: true,
      }),
    [currentFilters, params, pivotContext, setParams],
  )
  const savedFilters = activeFiltersForSave(currentFilters, TOPOLOGY_FILTER_DEFAULTS)
  const activeFilterCount = Object.keys(savedFilters).length

  useEffect(() => {
    const invalidContract = parsedPivot.hasContract && !parsedPivot.referencesValid
    const invalidEntity =
      Boolean(requestedNodeID) && !isPending && (!at || !comparison.isPending) && !selected
    const invalidIncident = Boolean(pivotContext.incidentId) && linkedIncident.isError
    if (invalidContract || invalidEntity || invalidIncident) {
      setParams(
        replacePivotContext(params, {
          ...pivotContext,
          incidentId: invalidContract || invalidIncident ? undefined : pivotContext.incidentId,
          selection: invalidContract || invalidEntity ? undefined : pivotContext.selection,
        }),
        {
          replace: true,
        },
      )
    }
  }, [
    at,
    comparison.isPending,
    isPending,
    linkedIncident.isError,
    params,
    parsedPivot.hasContract,
    parsedPivot.referencesValid,
    pivotContext,
    requestedNodeID,
    selected,
    setParams,
  ])

  useEffect(() => {
    const nextAt = topologyTime(params, pivotContext)
    setAt(nextAt)
    setTimeInput(toUTCDateTimeInput(nextAt))
  }, [params, pivotContext])

  function selectNode(node: TopoNode) {
    whatIf.reset()
    const next = new URLSearchParams(params)
    next.delete('preview')
    setParams(
      replacePivotContext(next, {
        ...pivotContext,
        selection: { kind: 'entity', id: node.id },
      }),
    )
  }

  const simulate = (target: string) => {
    whatIf.mutate({ target, at: at || undefined })
  }

  const previewTarget =
    params.get('preview') === 'blast' && !selected?.kubernetes && !selected?.cloud
      ? selected?.id
      : undefined
  useEffect(() => {
    const incidentReady = !pivotContext.incidentId || linkedIncident.data?.id
    if (!previewTarget || !incidentReady) return
    const key = `${previewTarget}|${at || 'live'}|${linkedIncident.data?.id ?? ''}`
    if (autoPreviewed.current === key) return
    autoPreviewed.current = key
    whatIf.mutate({ target: previewTarget, at: at || undefined })
  }, [at, linkedIncident.data?.id, pivotContext.incidentId, previewTarget, whatIf])

  const updateTime = (value: string) => {
    setTimeInput(value)
    whatIf.reset()
    if (!value) {
      setAt('')
      const next = new URLSearchParams(params)
      next.set('at', 'live')
      setParams(replacePivotContext(next, pivotContext))
      return
    }
    const next = new Date(`${value}Z`)
    if (!Number.isNaN(next.getTime())) {
      const absolute = next.toISOString()
      setAt(absolute)
      const nextParams = new URLSearchParams(params)
      nextParams.set('at', absolute)
      setParams(replacePivotContext(nextParams, pivotContext))
    }
  }

  return (
    <Page
      title="Topology"
      subtitle="The dependency graph across planes — and what breaks if an element fails."
    >
      <details className={styles.controls} data-topology-controls>
        <summary className={styles.controlsSummary}>
          <span className={styles.controlsStatus}>
            <Badge tone={at ? 'info' : 'success'}>
              {at ? 'Historical topology' : 'Live topology'}
            </Badge>
            <span>
              {filteredNodes.length} of {nodes.length} nodes ·{' '}
              {activeFilterCount === 0
                ? 'No active filters'
                : `${activeFilterCount} active filter${activeFilterCount === 1 ? '' : 's'}`}
            </span>
          </span>
          <strong>History &amp; filters</strong>
        </summary>
        <div className={styles.controlsBody}>
          {permissions.includes('entities.read') ? (
            <>
              {contexts.isError ? (
                <ErrorState description="Could not load tenant routing contexts for canonical topology." />
              ) : null}
              <Select
                label={t('entity.topology.routingContext')}
                value={contextID}
                onChange={(event) => {
                  const next = new URLSearchParams(params)
                  if (event.target.value) next.set('entity_context', event.target.value)
                  else {
                    next.delete('entity_context')
                    next.delete('include_kubernetes')
                  }
                  setParams(next, { replace: true })
                }}
                options={[{ value: '', label: t('entity.topology.rawOnly') }, ...contextOptions]}
              />
              {contextID ? (
                <label>
                  <input
                    type="checkbox"
                    checked={includeKubernetes}
                    onChange={(event) => {
                      const next = new URLSearchParams(params)
                      if (event.target.checked) next.set('include_kubernetes', 'true')
                      else next.delete('include_kubernetes')
                      setParams(next, { replace: true })
                    }}
                  />{' '}
                  {t('entity.topology.kubernetes')}
                </label>
              ) : null}
              {contexts.hasNextPage ? (
                <Button
                  onClick={() => void contexts.fetchNextPage()}
                  disabled={contexts.isFetchingNextPage}
                >
                  {contexts.isFetchingNextPage
                    ? t('entity.topology.loadingContexts')
                    : t('entity.topology.loadMoreContexts')}
                </Button>
              ) : null}
            </>
          ) : null}
          <label className={styles.inventoryControl}>
            <input
              type="checkbox"
              checked={includeCloud}
              onChange={(event) => {
                const next = new URLSearchParams(params)
                if (event.target.checked) next.set('include_cloud', 'true')
                else next.delete('include_cloud')
                setParams(next, { replace: true })
              }}
            />
            {t('entity.topology.cloud')}
          </label>
          <TopologyToolbar
            at={at}
            timeInput={timeInput}
            comparisonAt={comparisonAt}
            onTimeChange={updateTime}
            onLive={() => updateTime('')}
          />
          <TopologyFilters
            query={query}
            kind={kind}
            site={site}
            tag={tag}
            kindOptions={kindOptions}
            siteOptions={siteOptions}
            tagOptions={tagOptions}
            filters={savedFilters}
            onQueryChange={(nextQuery) => setFilter({ topo_q: nextQuery })}
            onChange={setFilter}
            onApply={(filters) =>
              setParams(
                topologySearchParams(params, pivotContext, {
                  topo_q: filters.topo_q ?? '',
                  topo_kind: filters.topo_kind ?? 'all',
                  topo_site: filters.topo_site ?? 'all',
                  topo_tag: filters.topo_tag ?? 'all',
                }),
                { replace: true },
              )
            }
          />
        </div>
      </details>

      {contextID && data?.canonical_projection_current_at ? (
        <p>
          {t('entity.topology.currentAsOf')}{' '}
          <time dateTime={data.canonical_projection_current_at}>
            {new Date(data.canonical_projection_current_at).toLocaleString()}
          </time>
          {'.'}
          {at ? ` ${t('entity.topology.historicalGraph')}` : ''}
          {data.canonical_projection_truncated ? ` ${t('entity.topology.truncated')}` : ''}
        </p>
      ) : null}

      {data?.cloud_latest_only ? (
        <p role="status" className={styles.safetyCopy}>
          {nodes.some((node) => node.cloud)
            ? t('entity.topology.cloudLatest')
            : t('entity.topology.cloudEmpty')}
        </p>
      ) : null}

      {at && comparison.isError ? (
        <ErrorState
          title="Topology comparison unavailable"
          description="The selected topology loaded, but the comparison snapshot could not be read."
        />
      ) : null}

      {isPending || isError || !data?.topology_running || nodes.length === 0 ? (
        <TopologyFallbackCard
          isPending={isPending}
          isError={isError}
          topologyRunning={data?.topology_running}
        />
      ) : (
        <div className={styles.grid}>
          <div className={styles.mainColumn}>
            <TopologyGraphCard
              layout={layout}
              coverageNotes={data.coverage?.notes ?? []}
              selected={selected}
              impact={impact}
              impacted={impacted}
              onSelect={selectNode}
            />
            {versionDiff && (
              <TopologyVersionDiffCard
                diff={versionDiff}
                from={comparison.data?.at ?? comparisonAt ?? 'live'}
                to={data.at ?? at}
                selectedID={selected?.cloud ? undefined : selected?.id}
              />
            )}
            <TopologyListCard
              nodes={filteredNodes}
              renderedCount={layout.nodes.length}
              selected={selected}
              onSelect={selectNode}
            />
          </div>
          <TopologySidePanel
            selected={selected}
            nodeLabels={nodeLabels}
            impact={impact}
            isSimulating={whatIf.isPending}
            simulationFailed={whatIf.isError}
            affectedIncidentID={linkedIncident.data?.id}
            at={at}
            onSimulate={simulate}
          />
        </div>
      )}

      {!at &&
      data?.topology_running &&
      ['flow.read', 'entities.read', 'metrics.read', 'events.read'].every((grant) =>
        permissions.includes(grant),
      ) ? (
        <TopologyTrafficWhatIf
          key={`${tenant.id}:${user.id}:${trafficContextID}:${selected?.id ?? ''}`}
          contextID={trafficContextID}
          noContexts={contexts.isSuccess && contextOptions.length === 0}
          node={selected}
          edges={edges}
          nodeLabels={nodeLabels}
        />
      ) : null}
      <IdentityConflictsCard surface="topology" />
      {!at && permissions.includes('agent.read') ? <A2AMeshTopologyCard /> : null}

      <ExplainView
        surface="topology"
        question="Explain the currently displayed topology and identify only evidence-backed dependency, routing, or change signals that matter in this view."
        subject={{ node: selected?.id }}
        pivotContext={pivotContext}
      />
    </Page>
  )
}

function topologySearchParams(
  current: URLSearchParams,
  pivotContext: PivotContext,
  filters: Record<string, string>,
): URLSearchParams {
  const next = new URLSearchParams(current)
  for (const [key, fallback] of Object.entries(TOPOLOGY_FILTER_DEFAULTS)) {
    const value = (filters[key] ?? fallback).trim()
    if (!value || value === fallback) next.delete(key)
    else next.set(key, value)
  }
  const contextFilters = { ...pivotContext.filters }
  for (const key of Object.keys(TOPOLOGY_FILTER_DEFAULTS)) delete contextFilters[key]
  Object.assign(contextFilters, activeFiltersForSave(filters, TOPOLOGY_FILTER_DEFAULTS))
  return replacePivotContext(next, { ...pivotContext, filters: contextFilters })
}

function topologyTime(params: URLSearchParams, context: PivotContext): string {
  const pageTime = params.get('at')
  if (pageTime === 'live') return ''
  return pageTime ?? context.to ?? ''
}

function toUTCDateTimeInput(value: string): string {
  const timestamp = Date.parse(value)
  if (!value || !Number.isFinite(timestamp)) return ''
  return new Date(timestamp).toISOString().slice(0, 16)
}

function A2AMeshTopologyCard() {
  const mesh = useA2AMeshTopology()
  const edges = mesh.data?.topology ?? []

  const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 2 })
  const millis = new Intl.NumberFormat(undefined, {
    style: 'unit',
    unit: 'millisecond',
    maximumFractionDigits: 2,
  })
  // Round trip and jitter come only from the initiator's echoes, so a site pair
  // that lost every probe has none.
  const latency = (value: number | undefined) => (value === undefined ? '—' : millis.format(value))
  const columns: Column<A2AMeshEdge>[] = [
    { key: 'from', header: 'From site', render: (edge) => edge.from_site },
    { key: 'to', header: 'To site', render: (edge) => edge.to_site },
    {
      key: 'status',
      header: 'Status',
      render: (edge) => {
        if (edge.status === 'healthy') return <Badge tone="success">Healthy</Badge>
        if (edge.status === 'degraded') return <Badge tone="warning">Degraded</Badge>
        return <Badge tone="info">Pending</Badge>
      },
    },
    {
      key: 'loss',
      header: 'Packet loss',
      numeric: true,
      render: (edge) => {
        const loss = edge.metrics?.['loss.ratio']
        return loss === undefined ? '—' : percent.format(loss)
      },
    },
    {
      key: 'rtt',
      header: 'Round trip',
      numeric: true,
      render: (edge) => latency(edge.metrics?.['rtt.avg.ms']),
    },
    {
      key: 'jitter',
      header: 'Jitter',
      numeric: true,
      render: (edge) => latency(edge.metrics?.['jitter.ms']),
    },
    {
      key: 'observed',
      header: 'Observed',
      render: (edge) =>
        edge.observed_at ? (
          <time dateTime={edge.observed_at}>{new Date(edge.observed_at).toLocaleString()}</time>
        ) : (
          '—'
        ),
    },
  ]
  let content = (
    <Table
      caption="Current directed site mesh edges"
      columns={columns}
      rows={edges}
      rowKey={(edge) => edge.session_id}
    />
  )
  if (mesh.isError) {
    content = <ErrorState title="Site mesh measurements unavailable" />
  } else if (mesh.isPending) {
    content = <LoadingState label="Loading site mesh measurements…" />
  } else if (edges.length === 0) {
    content = <EmptyState title="No live site mesh measurements" />
  }

  return (
    <Card data-site-mesh>
      <CardHeader
        title="Site mesh measurements"
        actions={
          <Button
            size="sm"
            variant="secondary"
            disabled={mesh.isFetching}
            onClick={() => void mesh.refetch()}
          >
            Refresh site mesh
          </Button>
        }
      />
      <CardBody>{content}</CardBody>
    </Card>
  )
}

function TopologyToolbar({
  at,
  timeInput,
  comparisonAt,
  onTimeChange,
  onLive,
}: {
  at: string
  timeInput: string
  comparisonAt?: string
  onTimeChange: (value: string) => void
  onLive: () => void
}) {
  return (
    <div className={styles.clock} role="group" aria-label="Topology version clock">
      <div className={styles.clockCopy}>
        <strong>Version clock</strong>
        <span>
          Scrub the graph without dropping the selected entity. Historical views explain every node
          and edge change against {comparisonAt ? 'the investigation start' : 'live'}.
        </span>
      </div>
      <div className={styles.toolbar}>
        <Field
          label="As of"
          hint="Version-clock times are UTC. Empty = live; pick a time to view the graph as it was."
          type="datetime-local"
          value={timeInput}
          onChange={(e) => onTimeChange(e.target.value)}
        />
        <Badge tone={at ? 'info' : 'success'}>{at ? `Selected ${at}` : 'Live topology'}</Badge>
        {at !== '' && (
          <Button variant="ghost" onClick={onLive}>
            Back to live
          </Button>
        )}
      </div>
    </div>
  )
}

function TopologyVersionDiffCard({
  diff,
  from,
  to,
  selectedID,
}: {
  diff: TopologyDiff
  from: string
  to: string
  selectedID?: string
}) {
  const changed =
    diff.addedNodes.length +
    diff.removedNodes.length +
    diff.changedNodes.length +
    diff.addedEdges.length +
    diff.removedEdges.length +
    diff.changedEdges.length
  return (
    <Card>
      <CardHeader
        title="Version changes"
        description={`${from} → ${to}; ${changed} explained graph change${changed === 1 ? '' : 's'}.`}
        actions={selectedID ? <Badge tone="accent">Selection preserved: {selectedID}</Badge> : null}
      />
      <CardBody>
        {changed === 0 ? (
          <p className={styles.noChanges}>No node or edge changes in this interval.</p>
        ) : (
          <div className={styles.diffGrid} aria-label="Topology version differences">
            <TopologyDiffGroup
              title="Added nodes"
              tone="success"
              items={diff.addedNodes.map(nodeSummary)}
            />
            <TopologyDiffGroup
              title="Removed nodes"
              tone="danger"
              items={diff.removedNodes.map(nodeSummary)}
            />
            <TopologyDiffGroup
              title="Changed nodes"
              tone="warning"
              items={diff.changedNodes.map(nodeSummary)}
            />
            <TopologyDiffGroup
              title="Added edges"
              tone="success"
              items={diff.addedEdges.map(edgeSummary)}
            />
            <TopologyDiffGroup
              title="Removed edges"
              tone="danger"
              items={diff.removedEdges.map(edgeSummary)}
            />
            <TopologyDiffGroup
              title="Changed edges"
              tone="warning"
              items={diff.changedEdges.map(edgeSummary)}
            />
          </div>
        )}
      </CardBody>
    </Card>
  )
}

function TopologyDiffGroup({
  title,
  tone,
  items,
}: {
  title: string
  tone: 'success' | 'danger' | 'warning'
  items: string[]
}) {
  return (
    <section className={styles.diffGroup} aria-label={title}>
      <h4>
        <Badge tone={tone}>{items.length}</Badge> {title}
      </h4>
      {items.length > 0 ? (
        <ul>
          {items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      ) : (
        <span>None</span>
      )}
    </section>
  )
}

function TopologyFilters({
  query,
  kind,
  site,
  tag,
  kindOptions,
  siteOptions,
  tagOptions,
  filters,
  onQueryChange,
  onChange,
  onApply,
}: {
  query: string
  kind: string
  site: string
  tag: string
  kindOptions: string[]
  siteOptions: string[]
  tagOptions: string[]
  filters: Record<string, string>
  onQueryChange: (query: string) => void
  onChange: (patch: Record<string, string>) => void
  onApply: (filters: Record<string, string>) => void
}) {
  const [draftQuery, setDraftQuery] = useState(query)

  useEffect(() => {
    setDraftQuery(query)
  }, [query])

  useEffect(() => {
    if (draftQuery === query) return undefined
    const handle = window.setTimeout(() => onQueryChange(draftQuery), 250)
    return () => window.clearTimeout(handle)
  }, [draftQuery, onQueryChange, query])

  return (
    <FilterBar>
      <Field
        label="Search topology"
        value={draftQuery}
        onChange={(e) => setDraftQuery(e.target.value)}
        placeholder="device, service, prefix, tag"
      />
      <Select
        label="Kind"
        value={kind}
        onChange={(e) => onChange({ topo_kind: e.target.value })}
        options={[
          { value: 'all', label: 'All kinds' },
          ...kindOptions.map((value) => ({ value, label: value })),
        ]}
      />
      <Select
        label="Site"
        value={site}
        onChange={(e) => onChange({ topo_site: e.target.value })}
        options={[
          { value: 'all', label: 'All sites' },
          ...siteOptions.map((value) => ({ value, label: value })),
        ]}
      />
      <Select
        label="Tag"
        value={tag}
        onChange={(e) => onChange({ topo_tag: e.target.value })}
        options={[
          { value: 'all', label: 'All tags' },
          ...tagOptions.map((value) => ({ value, label: value })),
        ]}
      />
      <SavedViews surface="topology" filters={filters} onApply={onApply} placeholder="Core graph" />
    </FilterBar>
  )
}

function unique(values: string[]): string[] {
  return Array.from(new Set(values.filter(Boolean))).sort((a, b) => a.localeCompare(b))
}

function activeFiltersForSave(
  filters: Record<string, string>,
  defaults: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(filters)) {
    const v = value.trim()
    if (v && v !== defaults[key]) out[key] = v
  }
  return out
}

function nodeMatches(
  node: TopoNode,
  filters: { query: string; kind: string; site: string; tag: string },
): boolean {
  const tags = node.tags ?? []
  if (filters.kind !== 'all' && node.kind !== filters.kind) return false
  if (filters.site !== 'all' && node.site !== filters.site) return false
  if (filters.tag !== 'all' && !tags.includes(filters.tag)) return false
  const q = filters.query.trim().toLowerCase()
  if (!q) return true
  return [
    node.id,
    node.kind,
    node.label,
    node.site ?? '',
    node.kubernetes?.namespace ?? '',
    node.cloud?.resource_id ?? '',
    node.cloud?.account ?? '',
    ...(node.cloud?.cidrs ?? []),
    ...tags,
  ]
    .join(' ')
    .toLowerCase()
    .includes(q)
}

function TopologyFallbackCard({
  isPending,
  isError,
  topologyRunning,
}: {
  isPending: boolean
  isError: boolean
  topologyRunning?: boolean
}) {
  return (
    <Card data-topology-graph>
      <CardHeader
        title="Dependency graph"
        description="Click a node to inspect it, then simulate its failure."
      />
      <CardBody>
        {isPending ? (
          <LoadingState label="Loading topology…" />
        ) : isError ? (
          <ErrorState description="Could not load the topology graph." />
        ) : !topologyRunning ? (
          <EmptyState
            icon="path"
            title="Topology not wired"
            description="The control plane started without a topology store."
            preview={<TopologyPreview />}
          />
        ) : (
          <EmptyState
            icon="path"
            title="No topology observed yet"
            description="Run a path discovery, or let eBPF/BGP/device telemetry stream in."
            preview={<TopologyPreview />}
          />
        )}
      </CardBody>
    </Card>
  )
}

function TopologyGraphCard({
  layout,
  coverageNotes,
  selected,
  impact,
  impacted,
  onSelect,
}: {
  layout: TopoLayout
  coverageNotes: string[]
  selected: TopoNode | null
  impact: WhatIfImpact | null
  impacted: ImpactOverlay
  onSelect: (node: TopoNode) => void
}) {
  const graphViewportRef = useRef<HTMLDivElement>(null)
  const [viewport, setViewport] = useState(() => initialGraphViewport(layout))

  useEffect(() => {
    const graphViewport = graphViewportRef.current
    if (!graphViewport) return undefined

    const update = () => {
      const next = measureGraphViewport(layout, graphViewport)
      setViewport((current) => (sameGraphViewport(current, next) ? current : next))
    }
    update()
    window.addEventListener('resize', update)
    const resizeObserver =
      typeof ResizeObserver === 'undefined' ? undefined : new ResizeObserver(update)
    resizeObserver?.observe(graphViewport)

    return () => {
      window.removeEventListener('resize', update)
      resizeObserver?.disconnect()
    }
  }, [layout])

  const moveViewport = (direction: -1 | 1) => {
    const graphViewport = graphViewportRef.current
    if (!graphViewport) return
    const page = Math.max(graphViewport.clientWidth * 0.8, T_NODE_W)
    graphViewport.scrollTo({
      left: graphViewport.scrollLeft + direction * page,
      behavior: 'auto',
    })
  }

  const visibleKinds = layout.columns
    .slice(Math.max(0, viewport.start - 1), viewport.end)
    .map((column) => column.kind)
    .join(', ')
  const position =
    viewport.start === 1 && viewport.end === viewport.total
      ? `All ${viewport.total} columns visible`
      : `${viewport.start === viewport.end ? 'Column' : 'Columns'} ${viewport.start}${
          viewport.start === viewport.end ? '' : `–${viewport.end}`
        } of ${viewport.total}`

  return (
    <Card className={styles.graphCard} data-topology-graph>
      <CardHeader
        title="Dependency graph"
        description="Explore the graph, select a node to inspect it, then simulate its failure."
      />
      <CardBody>
        {coverageNotes.length > 0 && (
          <div className={styles.coverage} role="note" aria-label="coverage gaps">
            {coverageNotes.map((n) => (
              <span key={n}>{n}</span>
            ))}
          </div>
        )}
        {layout.truncated && (
          <p className={styles.truncated}>
            Showing {layout.nodes.length} of {layout.total} nodes (densest view is capped for
            legibility).
          </p>
        )}
        {layout.nodes.length === 0 ? (
          <EmptyState title="No matching nodes" description="Adjust search or filters." />
        ) : (
          <>
            <div
              className={styles.graphNavigator}
              role="group"
              aria-label="Graph exploration controls"
              data-topology-navigation
            >
              <div className={styles.graphNavigatorCopy}>
                <strong>Explore graph</strong>
                <span aria-live="polite" data-topology-position>
                  {position}
                  {visibleKinds ? ` · ${visibleKinds}` : ''}
                </span>
              </div>
              <div className={styles.graphNavigatorActions}>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!viewport.canBack}
                  aria-controls="topology-graph-canvas"
                  onClick={() => moveViewport(-1)}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!viewport.canForward}
                  aria-controls="topology-graph-canvas"
                  onClick={() => moveViewport(1)}
                >
                  Next
                </Button>
              </div>
            </div>
            <div
              ref={graphViewportRef}
              className={styles.graphWrap}
              role="region"
              aria-label="Scrollable topology graph viewport"
              tabIndex={0}
              data-topology-viewport
              onScroll={(event) => {
                const next = measureGraphViewport(layout, event.currentTarget)
                setViewport((current) => (sameGraphViewport(current, next) ? current : next))
              }}
            >
              <svg
                id="topology-graph-canvas"
                role="group"
                aria-label="Topology graph"
                width={layout.width}
                height={layout.height}
                viewBox={`0 0 ${layout.width} ${layout.height}`}
              >
                <defs>
                  {/* Arrowheads inherit each edge's stroke via context-stroke. */}
                  <marker
                    id="topo-arrow"
                    viewBox="0 0 8 8"
                    refX="7"
                    refY="4"
                    markerWidth="7"
                    markerHeight="7"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 0 L 8 4 L 0 8 z" className={styles.arrowHead} />
                  </marker>
                </defs>
                {/* Kind bands + headers structure the dependency order. */}
                <g aria-hidden="true">
                  {layout.columns.map((column) => (
                    <g key={column.kind}>
                      <rect
                        className={styles.colBand}
                        x={column.x - T_BAND_PAD}
                        y={0}
                        width={T_NODE_W + T_BAND_PAD * 2}
                        height={layout.height}
                        rx={10}
                      />
                      <text className={styles.colHeader} x={column.x} y={T_HEADER - 12}>
                        {topologyKindLabel(column.kind)}
                      </text>
                    </g>
                  ))}
                </g>
                {layout.edges.map((e) => (
                  <path
                    key={e.id}
                    className={[
                      styles.edge,
                      e.kind === 'flow' ? styles.edgeFlow : '',
                      e.kind === 'routing' ? styles.edgeRouting : '',
                      e.kind.startsWith('cloud_')
                        ? styles.edgeCloud
                        : e.kind === 'device' || e.observed_at
                          ? styles.edgeDevice
                          : '',
                      impacted.edges.has(e.id) ? styles.edgeImpacted : '',
                    ]
                      .filter(Boolean)
                      .join(' ')}
                    d={edgePath(e)}
                    markerEnd="url(#topo-arrow)"
                  />
                ))}
                {layout.nodes.map((n) => (
                  <TopologyNode
                    key={n.id}
                    node={n}
                    selected={selected?.id === n.id}
                    failed={impact?.target === n.id}
                    impacted={impacted.nodes.has(n.id)}
                    onSelect={onSelect}
                  />
                ))}
              </svg>
            </div>
            <TopologyLegend layout={layout} />
          </>
        )}
      </CardBody>
    </Card>
  )
}

interface GraphViewport {
  start: number
  end: number
  total: number
  canBack: boolean
  canForward: boolean
}

function sameGraphViewport(left: GraphViewport, right: GraphViewport): boolean {
  return (
    left.start === right.start &&
    left.end === right.end &&
    left.total === right.total &&
    left.canBack === right.canBack &&
    left.canForward === right.canForward
  )
}

function initialGraphViewport(layout: TopoLayout): GraphViewport {
  const total = layout.columns.length
  return {
    start: total > 0 ? 1 : 0,
    end: total > 0 ? 1 : 0,
    total,
    canBack: false,
    canForward: total > 1,
  }
}

function measureGraphViewport(layout: TopoLayout, viewport: HTMLDivElement): GraphViewport {
  const initial = initialGraphViewport(layout)
  const svg = viewport.querySelector('svg')
  const renderedWidth = svg?.getBoundingClientRect().width ?? 0
  if (viewport.clientWidth <= 0 || renderedWidth <= 0 || layout.width <= 0) return initial

  const scale = renderedWidth / layout.width
  const left = viewport.scrollLeft / scale
  const right = (viewport.scrollLeft + viewport.clientWidth) / scale
  const visible = layout.columns
    .map((column, index) => ({ index, center: column.x + T_NODE_W / 2 }))
    .filter((column) => column.center >= left && column.center <= right)
  const start = (visible.at(0)?.index ?? 0) + 1
  const end = (visible.at(-1)?.index ?? start - 1) + 1

  return {
    start,
    end,
    total: layout.columns.length,
    canBack: viewport.scrollLeft > 1,
    canForward: viewport.scrollLeft + viewport.clientWidth < viewport.scrollWidth - 1,
  }
}

function TopologyListCard({
  nodes,
  renderedCount,
  selected,
  onSelect,
}: {
  nodes: TopoNode[]
  renderedCount: number
  selected: TopoNode | null
  onSelect: (node: TopoNode) => void
}) {
  const columns: Column<TopoNode>[] = [
    {
      key: 'kind',
      header: 'Kind',
      render: (node) => <Badge tone="info">{node.kind}</Badge>,
    },
    {
      key: 'label',
      header: 'Node',
      render: (node) => (
        <Button
          size="sm"
          variant={selected?.id === node.id ? 'primary' : 'ghost'}
          onClick={() => onSelect(node)}
        >
          {node.label}
        </Button>
      ),
    },
    { key: 'id', header: 'ID', render: (node) => <code>{node.id}</code> },
    { key: 'site', header: 'Site', render: (node) => node.site || 'none' },
    { key: 'tags', header: 'Tags', render: (node) => node.tags?.join(', ') || 'none' },
  ]

  return (
    <Card>
      <CardHeader
        title="Topology list"
        description={`${nodes.length} matching node${nodes.length === 1 ? '' : 's'}; graph renders ${renderedCount}.`}
      />
      <CardBody>
        <Table
          caption="Topology nodes"
          columns={columns}
          rows={nodes}
          rowKey={(node) => node.id}
          empty={<EmptyState title="No matching nodes" description="Adjust search or filters." />}
        />
      </CardBody>
    </Card>
  )
}

/** Node/edge kind → the token class carrying its categorical color. */
const KIND_CLASS: Record<string, string | undefined> = {
  service: styles.kindService,
  device: styles.kindDevice,
  as: styles.kindAs,
  prefix: styles.kindPrefix,
  host: styles.kindHost,
  hop: styles.kindHop,
  agent: styles.kindAgent,
  kubernetes_pod: styles.kindHost,
  kubernetes_service: styles.kindService,
  kubernetes_workload: styles.kindDevice,
  cloud_network: styles.kindAs,
  cloud_subnet: styles.kindPrefix,
  cloud_gateway: styles.kindDevice,
  cloud_peering: styles.kindService,
}

const CLOUD_PROVIDER_LABELS = { aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud' }

function kindClass(kind: string): string {
  if (kind.startsWith('kubernetes_')) return KIND_CLASS[kind] ?? styles.kindDevice
  return KIND_CLASS[kind] ?? styles.kindOther
}

function topologyKindLabel(kind: string): string {
  return kind.startsWith('kubernetes_') || kind.startsWith('cloud_')
    ? kind.replace(/_/g, ' ')
    : kind
}

const T_BAND_PAD = 14

function TopologyLegend({ layout }: { layout: TopoLayout }) {
  const edgeKinds = [...new Set(layout.edges.map((edge) => edge.kind))]
  return (
    <div className={styles.legend}>
      {layout.columns.map((column) => (
        <span key={column.kind} className={`${styles.legendItem} ${kindClass(column.kind)}`}>
          <span className={styles.legendNodeSwatch} aria-hidden="true" />
          {topologyKindLabel(column.kind)}
        </span>
      ))}
      {edgeKinds.map((kind) => (
        <span key={kind} className={styles.legendItem}>
          <svg className={styles.legendEdgeSwatch} viewBox="0 0 24 8" aria-hidden="true">
            <line
              className={[
                styles.edge,
                kind === 'flow' ? styles.edgeFlow : '',
                kind === 'routing' ? styles.edgeRouting : '',
                kind === 'device' || kind.startsWith('kubernetes_') ? styles.edgeDevice : '',
                kind.startsWith('cloud_') ? styles.edgeCloud : '',
              ]
                .filter(Boolean)
                .join(' ')}
              x1="1"
              y1="4"
              x2="23"
              y2="4"
            />
          </svg>
          {topologyKindLabel(kind)}
        </span>
      ))}
    </div>
  )
}

function TopologyNode({
  node,
  selected,
  failed,
  impacted,
  onSelect,
}: {
  node: TopoLayout['nodes'][number]
  selected: boolean
  failed: boolean
  impacted: boolean
  onSelect: (node: TopoNode) => void
}) {
  const select = () => onSelect(node)
  return (
    <g
      role="button"
      tabIndex={0}
      aria-label={`${topologyKindLabel(node.kind)} ${node.label}`}
      className={[
        styles.node,
        kindClass(node.kind),
        selected ? styles.nodeSelected : '',
        failed ? styles.nodeFailed : '',
        impacted ? styles.nodeImpacted : '',
      ]
        .filter(Boolean)
        .join(' ')}
      transform={`translate(${node.x}, ${node.y})`}
      onClick={select}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          select()
        }
      }}
    >
      <rect className={styles.nodeBox} width={T_NODE_W} height={T_NODE_H} rx={8} />
      <rect className={styles.nodeAccent} width={4} height={T_NODE_H} rx={2} />
      <text className={styles.nodeKind} x={10} y={15}>
        {topologyKindLabel(node.kind)}
      </text>
      <text className={styles.nodeLabel} x={10} y={30}>
        {node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label}
      </text>
    </g>
  )
}

function TopologySidePanel({
  selected,
  nodeLabels,
  impact,
  isSimulating,
  simulationFailed,
  affectedIncidentID,
  at,
  onSimulate,
}: {
  selected: TopoNode | null
  nodeLabels: ReadonlyMap<string, string>
  impact: WhatIfImpact | null
  isSimulating: boolean
  simulationFailed: boolean
  affectedIncidentID?: string
  at: string
  onSimulate: (target: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className={styles.side}>
      <Card>
        <CardHeader title="Inspector" />
        <CardBody>
          {!selected ? (
            <EmptyState
              icon="path"
              title="No node selected"
              description="Click a node in the graph."
            />
          ) : (
            <>
              <dl className={styles.detailList}>
                <dt>Node</dt>
                <dd>
                  <code>{selected.id}</code>
                </dd>
                <dt>Kind</dt>
                <dd>
                  <Badge tone="info">{topologyKindLabel(selected.kind)}</Badge>
                </dd>
                <dt>Label</dt>
                <dd>{selected.label}</dd>
                {selected.canonical_status ? (
                  <>
                    <dt>{t('entity.topology.currentIdentity')}</dt>
                    <dd>
                      {t(`entity.topology.status.${selected.canonical_status}`)}
                      {selected.canonical_entity_id ? (
                        <>
                          {' '}
                          · <code>{selected.canonical_entity_id}</code>
                        </>
                      ) : null}
                    </dd>
                  </>
                ) : null}
                {selected.cloud ? (
                  <>
                    <dt>{t('entity.topology.cloudSource')}</dt>
                    <dd>
                      {CLOUD_PROVIDER_LABELS[selected.cloud.provider]} · {selected.cloud.account} ·{' '}
                      {selected.cloud.location}
                    </dd>
                    <dt>{t('entity.topology.cloudResource')}</dt>
                    <dd>
                      <code>{selected.cloud.resource_id}</code>
                    </dd>
                    <dt>{t('entity.topology.cloudType')}</dt>
                    <dd>{selected.cloud.type.replace(/_/g, ' ')}</dd>
                    {selected.cloud.state ? (
                      <>
                        <dt>{t('entity.topology.cloudState')}</dt>
                        <dd>{selected.cloud.state}</dd>
                      </>
                    ) : null}
                    {selected.cloud.cidrs?.length ? (
                      <>
                        <dt>{t('entity.topology.cloudPrefixes')}</dt>
                        <dd>{selected.cloud.cidrs.join(', ')}</dd>
                      </>
                    ) : null}
                    {selected.cloud.external ? (
                      <>
                        <dt>{t('entity.topology.cloudPeer')}</dt>
                        <dd>{t('entity.topology.cloudPeerExternal')}</dd>
                      </>
                    ) : null}
                    <dt>{t('entity.topology.kubernetesObservedAt')}</dt>
                    <dd>
                      <time dateTime={selected.cloud.observed_at}>
                        {new Date(selected.cloud.observed_at).toLocaleString()}
                      </time>
                    </dd>
                  </>
                ) : selected.kubernetes ? (
                  <>
                    <dt>{t('entity.topology.kubernetesNamespace')}</dt>
                    <dd>{selected.kubernetes.namespace}</dd>
                    <dt>{t('entity.topology.kubernetesCluster')}</dt>
                    <dd>
                      <code>{selected.kubernetes.cluster_id}</code>
                    </dd>
                    <dt>{t('entity.topology.kubernetesObservedAt')}</dt>
                    <dd>
                      <time dateTime={selected.kubernetes.observed_at}>
                        {new Date(selected.kubernetes.observed_at).toLocaleString()}
                      </time>
                    </dd>
                  </>
                ) : (
                  <>
                    <dt>Site</dt>
                    <dd>{selected.site || 'none'}</dd>
                    <dt>Tags</dt>
                    <dd>{selected.tags?.join(', ') || 'none'}</dd>
                  </>
                )}
              </dl>
              {!selected.kubernetes && !selected.cloud ? (
                <>
                  <p className={styles.simulationAction}>
                    <Button onClick={() => onSimulate(selected.id)} disabled={isSimulating}>
                      {isSimulating ? 'Simulating…' : 'Simulate failure (dry-run)'}
                    </Button>
                  </p>
                  <p className={styles.safetyCopy}>
                    Observe only. This tenant/RBAC-scoped preview executes and prevents nothing.
                  </p>
                </>
              ) : null}
            </>
          )}
        </CardBody>
      </Card>

      {impact && (
        <ImpactCard
          impact={impact}
          names={nodeLabels}
          affectedIncidentID={affectedIncidentID}
          at={at}
        />
      )}
      {simulationFailed && (
        <Card>
          <CardBody>
            <ErrorState description="Simulation failed — the element may not exist at that time." />
          </CardBody>
        </Card>
      )}
    </div>
  )
}

/** ImpactCard renders the what-if prediction: broken/rerouted paths with
 * routes, affected tests/services/incidents/SLOs, confidence, and gaps. */
function ImpactCard({
  impact,
  names,
  affectedIncidentID,
  at,
}: {
  impact: WhatIfImpact
  names: ReadonlyMap<string, string>
  affectedIncidentID?: string
  at: string
}) {
  const impactedTests = impact.impacted_tests ?? []
  // The answer is long and appears below the graph: go to it, or the button seems to do nothing.
  const card = useRef<HTMLDivElement>(null)
  useEffect(() => {
    // Nothing is returned: scrollIntoView answers with a promise, which React would call as a clean-up.
    card.current?.scrollIntoView?.({ block: 'start' })
  }, [impact])
  // An element goes by the name that the map shows, and by its ID when the map does not hold it.
  const named = (node: string) => names.get(node) || node
  // The last answer of a trace comes from the target itself, so it is not a stop of its own.
  const routeOf = (route: string[]) =>
    route
      .filter((node, i) => route[i + 1]?.replace(/^host:/, 'hop:') !== node)
      .map(named)
      .join(' → ')
  const nothing = [
    impact.broken_paths,
    impact.rerouted_paths,
    impactedTests,
    impact.impacted_services,
    impact.impacted_prefixes,
    impact.disconnected,
    impact.impacted_slos,
  ].every((list) => list.length === 0)
  const confidence = impact.confidence ?? {
    level: 'low' as const,
    score: 0,
    basis: 'The server did not report confidence coverage.',
  }
  const coverageNotes = impact.coverage.notes ?? []
  const sloCoverageMissing = coverageNotes.some((note) => note.includes('slo impact not wired'))
  return (
    <div ref={card}>
      <Card>
        <CardHeader
          title="Predicted impact · observe-only dry-run"
          description={`If ${named(impact.target)} fails — a prediction, not execution or prevention.`}
        />
        <CardBody>
          {nothing ? (
            <TopologyNothingKnown target={impact.target} live={!at} />
          ) : (
            <TopologyAnswer impact={impact} />
          )}
          <div className={styles.safetyBar} aria-label="simulation safety">
            <Badge tone="warning">DRY-RUN</Badge>
            <Badge tone="neutral">OBSERVE ONLY</Badge>
            <span>
              Tenant/RBAC scoped. The server audits this preview; export gets an export receipt.
            </span>
          </div>
          <div className={styles.confidence} aria-label="simulation confidence">
            <Badge
              tone={
                confidence.level === 'high'
                  ? 'success'
                  : confidence.level === 'medium'
                    ? 'warning'
                    : 'danger'
              }
            >
              {confidence.level} confidence · {confidence.score}% coverage
            </Badge>
            <span>{confidence.basis}. Coverage is not probability or a guarantee.</span>
          </div>
          <div className={styles.coverage} role="note" aria-label="simulation coverage gaps">
            <strong>Coverage gaps</strong>
            <span>
              Edges: path {impact.coverage.path_edges}, flow {impact.coverage.flow_edges}, routing{' '}
              {impact.coverage.routing_edges}, device {impact.coverage.device_edges}, physical{' '}
              {impact.coverage.physical_edges ?? 0}.
            </span>
            {coverageNotes.length > 0 ? (
              coverageNotes.map((note) => <span key={note}>{note}</span>)
            ) : (
              <span>No declared graph or SLO coverage gaps.</span>
            )}
          </div>
          <dl className={styles.detailList}>
            <dt>Broken paths</dt>
            <dd>
              {impact.broken_paths.length === 0 ? (
                '0'
              ) : (
                <ul className={styles.impactList} aria-label="broken paths">
                  {impact.broken_paths.map((p) => (
                    <li key={`${p.from}-${p.to}`}>
                      <Badge tone="danger">broken</Badge> {named(p.from)} → {named(p.to)}
                      <div className={styles.route}>lost route {routeOf(p.route)}</div>
                    </li>
                  ))}
                </ul>
              )}
            </dd>
            <dt>Rerouted</dt>
            <dd>
              {impact.rerouted_paths.length === 0 ? (
                '0'
              ) : (
                <ul className={styles.impactList} aria-label="rerouted paths">
                  {impact.rerouted_paths.map((p) => (
                    <li key={`${p.from}-${p.to}`}>
                      <Badge tone="warning">rerouted</Badge> {named(p.from)} → {named(p.to)}
                      <div className={styles.route}>original {routeOf(p.route)}</div>
                      <div className={styles.route}>alternate {routeOf(p.alt_route ?? [])}</div>
                    </li>
                  ))}
                </ul>
              )}
            </dd>
            <dt>Affected tests</dt>
            <dd>
              {impactedTests.length === 0 ? (
                '0'
              ) : (
                <ul className={styles.impactList} aria-label="affected tests">
                  {impactedTests.map((test) => (
                    <li key={`${test.agent_id}-${test.target}-${test.status}`}>
                      <Badge tone={test.status === 'broken' ? 'danger' : 'warning'}>
                        {test.status}
                      </Badge>{' '}
                      {named(test.agent_id)} → {named(test.target)}
                    </li>
                  ))}
                </ul>
              )}
            </dd>
            <dt>Services</dt>
            <dd>{impact.impacted_services.map(named).join(', ') || '0'}</dd>
            <dt>Prefixes</dt>
            <dd>{impact.impacted_prefixes.map(named).join(', ') || '0'}</dd>
            <dt>Disconnected</dt>
            <dd>{impact.disconnected.map(named).join(', ') || '0'}</dd>
            <dt>Affected incidents</dt>
            <dd>{affectedIncidentID ?? '0 linked incident evidence objects'}</dd>
            <dt>Known SLO impact</dt>
            <dd>
              {impact.impacted_slos.length
                ? impact.impacted_slos.join(', ')
                : sloCoverageMissing
                  ? 'Unknown — SLO impact is not wired'
                  : '0 known impacted SLOs'}
            </dd>
          </dl>
          <div className={styles.exportRow}>
            <a
              className={styles.exportLink}
              href={topologyWhatIfExportHref(impact.target, impact.at || at || undefined)}
              download
            >
              Export audited JSON
            </a>
            <span>Saving is not implicit; this deliberate export is audit-recorded.</span>
          </div>
        </CardBody>
      </Card>
    </div>
  )
}

interface TopologyDiff {
  addedNodes: TopoNode[]
  removedNodes: TopoNode[]
  changedNodes: TopoNode[]
  addedEdges: TopoEdge[]
  removedEdges: TopoEdge[]
  changedEdges: TopoEdge[]
}

function diffTopology(from: TopologyResponse, to: TopologyResponse): TopologyDiff {
  // Cloud sources retain a latest complete snapshot, so there is no cloud
  // history to compare with the dependency graph's earlier version.
  const fromNodes = new Map(from.nodes.filter((node) => !node.cloud).map((node) => [node.id, node]))
  const toNodes = new Map(to.nodes.filter((node) => !node.cloud).map((node) => [node.id, node]))
  const fromEdges = new Map(
    from.edges
      .filter((edge) => !edge.kind.startsWith('cloud_'))
      .map((edge) => [topologyEdgeID(edge), edge]),
  )
  const toEdges = new Map(
    to.edges
      .filter((edge) => !edge.kind.startsWith('cloud_'))
      .map((edge) => [topologyEdgeID(edge), edge]),
  )
  return {
    addedNodes: [...toNodes.values()].filter((node) => !fromNodes.has(node.id)),
    removedNodes: [...fromNodes.values()].filter((node) => !toNodes.has(node.id)),
    changedNodes: [...toNodes.values()].filter((node) => {
      const previous = fromNodes.get(node.id)
      return previous ? topologyNodeState(previous) !== topologyNodeState(node) : false
    }),
    addedEdges: [...toEdges.values()].filter((edge) => !fromEdges.has(topologyEdgeID(edge))),
    removedEdges: [...fromEdges.values()].filter((edge) => !toEdges.has(topologyEdgeID(edge))),
    changedEdges: [...toEdges.values()].filter((edge) => {
      const previous = fromEdges.get(topologyEdgeID(edge))
      return previous ? (previous.label ?? '') !== (edge.label ?? '') : false
    }),
  }
}

function topologyNodeState(node: TopoNode): string {
  return JSON.stringify({
    kind: node.kind,
    label: node.label,
    site: node.site ?? '',
    tags: [...(node.tags ?? [])].sort((left, right) => left.localeCompare(right)),
  })
}

function topologyEdgeID(edge: TopoEdge): string {
  return `${edge.from}|${edge.kind}|${edge.to}`
}

function nodeSummary(node: TopoNode): string {
  return `${node.kind} ${node.label} (${node.id})`
}

function edgeSummary(edge: TopoEdge): string {
  return `${edge.from} → ${edge.to} [${edge.kind}]${edge.label ? ` ${edge.label}` : ''}`
}

type ImpactOverlay = {
  nodes: Set<string>
  edges: Set<string>
}

/** impactedNodeIDs derives the overlay sets from a simulation result. */
function impactedNodeIDs(impact: WhatIfImpact | null): ImpactOverlay {
  const nodes = new Set<string>()
  const edges = new Set<string>()
  if (!impact) return { nodes, edges }
  for (const p of [...impact.broken_paths, ...impact.rerouted_paths]) {
    nodes.add(p.from)
    nodes.add(p.to)
    for (let i = 0; i + 1 < p.route.length; i++) {
      edges.add(`${p.route[i]}|path|${p.route[i + 1]}`)
    }
  }
  for (const s of impact.impacted_services) nodes.add(s)
  for (const s of impact.impacted_prefixes) nodes.add(s)
  for (const s of impact.disconnected) nodes.add(s)
  return { nodes, edges }
}
