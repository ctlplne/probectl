// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import styles from './PathOverlay.module.css'
import { Button, ErrorState, Field, LoadingState, Select } from '../components'
import { usePathOverlay, type PathOverlayItem, type PathSnapshot } from '../api/paths'
import { PathTimeStrip } from './PathTimeStrip'
import {
  analyzeOverlay,
  assignNetworks,
  buildOverlay,
  eachWay,
  lossOf,
  networkName,
  rttOf,
  tracerouteText,
  type DelayMetric,
  type OverlayEdge,
  type OverlayGraph,
  type OverlayNetwork,
  type OverlayNode,
  type OverlaySource,
  type WayRoute,
} from './pathOverlay'
import { fitColumnWidth, layoutOverlay } from './pathOverlayLayout'
import { PathOverlayGraph, type OverlaySelection, type OverlayThresholds } from './PathOverlayGraph'
import { DateTime } from '../time/DateTime'
import { useI18n } from '../i18n/useI18n'
import { formatPercentValue, formatUnit } from '../i18n/number'
import {
  COLLAPSE_HOPS,
  DELAY_MS,
  LOSS_PCT,
  MAX_HIGHLIGHT_LENGTH,
  MAX_OPEN_NETWORKS,
  ZOOM_STEPS,
  clampNumber,
  type PathGraphOptions,
} from './pathViewOptions'
import { NEAR_CAPACITY_PCT, deviceName, type OwnedInterface } from './ownedInterfaces'
import { roundChanges } from './routeChanges'
import { geoConflicts, type GeoConflict } from './geoLatency'
import { dscpOf, dscpWords, mtuLimitWords, mtuResultWords, quoteFindings } from './pathQuotes'

const GEOMETRY = { rowH: 68, top: 44, bottom: 30 }
const LABEL_MIN_COLUMN = 96

function useWidth<T extends HTMLElement>() {
  const ref = useRef<T | null>(null)
  const [width, setWidth] = useState(880)
  useEffect(() => {
    const el = ref.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(([entry]) => {
      const next = Math.round(entry.contentRect.width)
      if (next > 0) setWidth(next)
    })
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  return [ref, width] as const
}

/** Room for the vantage names on the left and the target's label on the
 * right, sized to the labels themselves (approximate caption widths). */
function marginsFor(graph: OverlayGraph) {
  const longest = (kind: OverlayNode['kind']) =>
    graph.nodes.filter((n) => n.kind === kind).reduce((m, n) => Math.max(m, n.label.length), 0)
  const targetIP = graph.nodes
    .filter((n) => n.kind === 'destination')
    .reduce((m, n) => Math.max(m, (n.ip ?? '').length), 0)
  // Room for the labels themselves (about 8px a character at caption size),
  // so no label or hit area runs past the graph's own edge.
  return {
    left: Math.min(160, Math.max(72, Math.min(longest('source'), 16) * 8 + 34)),
    right: Math.min(
      230,
      Math.max(96, Math.max(Math.min(longest('destination'), 20), targetIP) * 8 + 44),
    ),
  }
}

function toSources(items: PathOverlayItem[]): OverlaySource[] {
  return items.map((item) => ({
    vantage: item.vantage,
    label: item.agent_name ?? item.label,
    // An agent test's round ends at another agent: name it, not its ID.
    path: item.peer_agent_name
      ? { ...item.path, target: `Agent ${item.peer_agent_name}` }
      : item.path,
    observedAt: item.observed_at,
  }))
}

/** One way of an agent test, in words: "edge-a → edge-b". */
function directionLabel(item: PathOverlayItem) {
  return `${item.agent_name ?? item.label} → ${item.peer_agent_name ?? item.peer_agent_id ?? 'peer'}`
}

function matchesQuery(node: OverlayNode, query: string) {
  const fields = [
    node.ip,
    node.hostname,
    node.label,
    node.network?.name,
    node.network?.asn ? `AS${node.network.asn}` : undefined,
    node.network?.prefix,
    node.network?.country,
    node.network?.ixp,
    ...node.measures.map((m) => m.node.geo?.city),
  ]
  return fields.some((f) => f && f.toLowerCase().includes(query))
}

/** A number field that keeps what the reader types while the view holds the
 * parsed value: typing a blank or an out-of-range number never fights the
 * reader, and a value that changes elsewhere (a link, Back) replaces it. */
function useNumberDraft(
  value: number,
  parse: (raw: string) => number,
  commit: (n: number) => void,
) {
  const [draft, setDraft] = useState(String(value))
  if (parse(draft) !== value) setDraft(String(value))
  const onChange = (raw: string) => {
    setDraft(raw)
    const next = parse(raw)
    if (next !== value) commit(next)
  }
  return [draft, onChange] as const
}

const parseLoss = (raw: string) => clampNumber(raw, LOSS_PCT.min, LOSS_PCT.max, LOSS_PCT.fallback)
const parseDelay = (raw: string) => clampNumber(raw, DELAY_MS.min, DELAY_MS.max, DELAY_MS.fallback)
const parseCollapse = (raw: string) =>
  Math.trunc(clampNumber(raw, COLLAPSE_HOPS.min, COLLAPSE_HOPS.max, COLLAPSE_HOPS.min))

export interface PathOverlayViewProps {
  testId: string
  target: string
  /** What the reader chose to see. The page keeps these in its link. */
  options: PathGraphOptions
  onOptionsChange: (next: PathGraphOptions) => void
  /** Copies a link that opens this view; unset hides the button. */
  onCopyLink?: () => void
  linkCopied?: boolean
  /** The tenant's own interfaces on the path, by address, with what their
   * polled counters say. Absent without the entities permission. */
  owned?: ReadonlyMap<string, OwnedInterface>
  /** Show each vantage's newest round at or before this time (RFC 3339). */
  at?: string
  /** Drawn alone when the overlay is unavailable or empty (an older control
   * plane, or no vantage has a round yet): the page's own path. */
  fallback?: PathOverlayItem
  /** The responder the page has selected (hop table, links). */
  selectedIp?: string
  /** Called when the reader selects a responder on the graph, or clears it. */
  onSelectHop?: (ip: string | null) => void
  /** Called when the reader asks for one vantage's own round (lower panels). */
  onFocusVantage?: (vantage: string) => void
  /** Discovery rounds of the page's vantage, for the time strip. */
  rounds?: PathSnapshot[]
  selectedRoundId?: string
  onSelectRound?: (round: PathSnapshot) => void
}

export function PathOverlayView({
  testId,
  target,
  options,
  onOptionsChange,
  onCopyLink,
  linkCopied,
  owned,
  at,
  fallback,
  selectedIp,
  onSelectHop,
  onFocusVantage,
  rounds,
  selectedRoundId,
  onSelectRound,
}: PathOverlayViewProps) {
  const { locale } = useI18n()
  const overlay = usePathOverlay(testId, at)
  const [canvasRef, canvasWidth] = useWidth<HTMLDivElement>()
  // Hover cards render here, beside the scrolling canvas, so a short graph
  // does not cut them off.
  const [tipLayer, setTipLayer] = useState<HTMLDivElement | null>(null)
  const { group, metric, lossPct, delayMs, highlight: query, zoom } = options
  const [selection, setSelection] = useState<OverlaySelection | null>(null)
  const expanded = useMemo<ReadonlySet<string>>(() => new Set(options.open), [options.open])
  const view = options.text ? 'text' : 'graph'
  const change = (patch: Partial<PathGraphOptions>) => onOptionsChange({ ...options, ...patch })
  // The graph and the link use the parsed values; the fields keep the typing.
  const [lossInput, typeLoss] = useNumberDraft(lossPct, parseLoss, (n) => change({ lossPct: n }))
  const [delayInput, typeDelay] = useNumberDraft(delayMs, parseDelay, (n) => change({ delayMs: n }))
  const [nearInput, typeNear] = useNumberDraft(options.collapseNear, parseCollapse, (n) =>
    change({ collapseNear: n }),
  )
  const [farInput, typeFar] = useNumberDraft(options.collapseFar, parseCollapse, (n) =>
    change({ collapseFar: n }),
  )
  /** Opens a collapsed run: a network again, or one end of the route. */
  const expand = (key: string) => {
    if (key === 'end:near') change({ collapseNear: 0 })
    else if (key === 'end:far') change({ collapseFar: 0 })
    else if (!expanded.has(key)) change({ open: [...options.open, key].slice(-MAX_OPEN_NETWORKS) })
  }

  const items = useMemo(() => {
    const served = overlay.data?.items ?? []
    if (served.length > 0) return served
    return fallback ? [fallback] : []
  }, [overlay.data, fallback])
  // A link may name a vantage this test no longer has: then show them all.
  const show = items.some((i) => i.vantage === options.show) ? options.show : 'all'
  const thresholds = useMemo<OverlayThresholds>(
    () => ({ lossRatio: lossPct / 100, delayMs }),
    [lossPct, delayMs],
  )
  const vantageLabels = useMemo(
    () => new Map(items.map((i) => [i.vantage, i.agent_name ? `Agent ${i.agent_name}` : i.label])),
    [items],
  )

  // Colour slots come from every vantage, so filtering never repaints a network.
  const networks = useMemo<OverlayNetwork[]>(() => {
    if (items.length === 0) return []
    const all = buildOverlay(toSources(items), { metric, groupNetworks: false })
    layoutOverlay(all, { colW: 80, ...GEOMETRY, ...marginsFor(all) })
    return assignNetworks(all.nodes)
  }, [items, metric])
  const slots = useMemo(() => new Map(networks.map((n) => [n.key, n.slot])), [networks])

  const shown = useMemo(
    () => (show === 'all' ? items : items.filter((i) => i.vantage === show)),
    [items, show],
  )
  const { graph, size, colW } = useMemo(() => {
    const g = buildOverlay(toSources(shown), {
      metric,
      groupNetworks: group,
      expanded,
      keepIP: selectedIp,
      collapseNear: options.collapseNear,
      collapseFar: options.collapseFar,
      groupVantages: options.vantages === 'each' ? undefined : options.vantages,
    })
    const margins = marginsFor(g)
    const probe = layoutOverlay(g, { colW: 80, ...GEOMETRY, ...margins })
    const fit = fitColumnWidth(probe.layers, canvasWidth, margins.left, margins.right)
    const width = fit * ZOOM_STEPS[zoom]
    const laid = layoutOverlay(g, { colW: width, ...GEOMETRY, ...margins })
    return { graph: g, size: laid, colW: width }
  }, [
    shown,
    metric,
    group,
    expanded,
    canvasWidth,
    zoom,
    selectedIp,
    options.collapseNear,
    options.collapseFar,
    options.vantages,
  ])
  const findings = useMemo(() => analyzeOverlay(graph, thresholds), [graph, thresholds])
  // How each of the page vantage's rounds changed from the one before.
  const changes = useMemo(() => roundChanges(rounds ?? []), [rounds])
  // Located hops that answered faster than light allows from an earlier one.
  const conflicts = useMemo(() => geoConflicts(shown), [shown])
  const km = (v: number) => formatUnit(v, 'km', locale, { maximumFractionDigits: 0 })
  const geoDoubts = useMemo(() => new Set(conflicts.map((c) => c.far.ip)), [conflicts])
  // What the routers' quotes and the path-MTU probe say: DSCP re-marked,
  // source translated, a link that refused a larger packet.
  const quotes = useMemo(() => quoteFindings(shown), [shown])
  const { edgeNotes, nodeNotes } = useMemo(() => {
    const edges = new Map<string, string[]>()
    const nodes = new Map<string, string[]>()
    const note = (map: Map<string, string[]>, key: string | undefined, text: string) => {
      if (key) map.set(key, [...(map.get(key) ?? []), text])
    }
    const idOf = (ip: string) =>
      graph.nodes.find((n) => n.ip === ip && (n.kind === 'hop' || n.kind === 'destination'))?.id
    const into = (vantage: string, at: string, from?: string) =>
      graph.edges.find(
        (e) =>
          e.to === idOf(at) && (!from || e.from === idOf(from)) && e.vantages.includes(vantage),
      )?.id
    const outOf = (vantage: string, router: string) =>
      graph.edges.find((e) => e.from === idOf(router) && e.vantages.includes(vantage))?.id
    for (const r of quotes.remarks) {
      note(edges, into(r.vantage, r.at, r.from), 'DSCP')
      note(
        nodes,
        r.at,
        `DSCP re-marked before here: ${dscpWords(r.sent)} became ${dscpWords(r.seen)}`,
      )
    }
    for (const t of quotes.translations) {
      note(edges, into(t.vantage, t.at, t.from), 'NAT')
      note(nodes, t.at, `source address translated before here, to ${t.translated}`)
    }
    for (const l of quotes.limits) {
      note(edges, outOf(l.vantage, l.router), l.mtu > 0 ? `MTU ${l.mtu}` : 'MTU ?')
      note(
        nodes,
        l.router,
        l.mtu > 0
          ? `its next link carries at most ${l.mtu} bytes`
          : 'it refused a probe as too big for its next link',
      )
    }
    return { edgeNotes: edges, nodeNotes: nodes }
  }, [graph, quotes])
  // The tenant's own interfaces among the hops on the graph (collapsed ones
  // included), problems first.
  const mine = useMemo(() => {
    if (!owned || owned.size === 0) return []
    const ips = new Set(
      graph.nodes.flatMap((n) => [n.ip, ...(n.members ?? []).map((m) => m.ip)]).filter(Boolean),
    )
    return Array.from(owned.values())
      .filter((o) => ips.has(o.ip))
      .sort((a, b) => Number(b.state === 'problem') - Number(a.state === 'problem'))
  }, [graph, owned])
  // A two-way agent test compares its two directions whatever is shown.
  const ways = useMemo(() => eachWay(items), [items])
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return null
    return new Set(graph.nodes.filter((n) => matchesQuery(n, q)).map((n) => n.id))
  }, [graph, query])

  const byID = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph])
  // The page's selection (hop table, a shared link) selects the same responder here.
  useEffect(() => {
    if (!selectedIp) return
    const node = byID.get(`ip:${selectedIp}`) ?? byID.get(`dst:${selectedIp}`)
    if (node)
      setSelection((cur) =>
        cur?.kind === 'node' && cur.id === node.id ? cur : { kind: 'node', id: node.id },
      )
  }, [selectedIp, byID])
  function select(next: OverlaySelection | null) {
    setSelection(next)
    if (!onSelectHop) return
    const node = next?.kind === 'node' ? byID.get(next.id) : undefined
    onSelectHop(node?.ip && (node.kind === 'hop' || node.kind === 'destination') ? node.ip : null)
  }
  const selectedNode = selection?.kind === 'node' ? byID.get(selection.id) : undefined
  const selectedEdge =
    selection?.kind === 'edge' ? graph.edges.find((e) => e.id === selection.id) : undefined
  const ms = (v: number) => formatUnit(v, 'ms', locale, { maximumFractionDigits: v < 10 ? 1 : 0 })
  const pct = (r: number) => formatPercentValue(r * 100, locale, { maximumFractionDigits: 0 })
  const nodeName = (n?: OverlayNode) =>
    n ? (n.kind === 'group' ? networkName(n.network) : (n.hostname ?? n.ip ?? n.label)) : ''

  if (overlay.isPending && !fallback) return <LoadingState label="Loading every vantage's path…" />
  if (overlay.isError && !fallback) {
    return <ErrorState description={overlay.error?.message ?? 'Could not load the paths.'} />
  }
  if (items.length === 0) {
    return <p className={styles.hint}>No vantage has traced this test yet.</p>
  }

  // A two-way agent test's vantages are its two directions.
  const twoWay = items.some((i) => i.direction === 'reverse')
  const vantageOptions = [
    { value: 'all', label: twoWay ? 'Both directions' : `All vantages (${items.length})` },
    ...items.map((i) => ({
      value: i.vantage,
      label: i.direction ? directionLabel(i) : (vantageLabels.get(i.vantage) ?? i.vantage),
    })),
  ]
  const fitLabel = zoom === 0 ? 'Fitted to width' : `Zoom ${Math.round(ZOOM_STEPS[zoom] * 100)}%`

  return (
    <div className={styles.overlay} data-path-overlay>
      <div className={styles.toolbar} role="group" aria-label="Path view controls">
        <Select
          label={twoWay ? 'Direction' : 'Show'}
          value={show}
          options={vantageOptions}
          onChange={(e) => {
            // The page keeps its selected hop; the graph selects it again
            // when the routes now shown pass through it.
            change({ show: e.target.value })
            setSelection(null)
          }}
        />
        <Select
          label="Vantages"
          value={options.vantages}
          options={[
            { value: 'each', label: 'Each on its own' },
            { value: 'network', label: 'Grouped by network' },
            { value: 'country', label: 'Grouped by country' },
          ]}
          onChange={(e) => {
            change({ vantages: e.target.value as PathGraphOptions['vantages'] })
            setSelection(null)
          }}
        />
        <Select
          label="Delay"
          value={metric}
          options={[
            { value: 'min', label: 'Minimum' },
            { value: 'avg', label: 'Average' },
            { value: 'max', label: 'Maximum' },
          ]}
          onChange={(e) => change({ metric: e.target.value as DelayMetric })}
        />
        <Field
          className={styles.narrowField}
          label="Loss ≥ (%)"
          type="number"
          min={LOSS_PCT.min}
          max={LOSS_PCT.max}
          step={1}
          value={lossInput}
          onChange={(e) => typeLoss(e.target.value)}
        />
        <Field
          className={styles.narrowField}
          label="Delay ≥ (ms)"
          type="number"
          min={DELAY_MS.min}
          max={DELAY_MS.max}
          step={5}
          value={delayInput}
          onChange={(e) => typeDelay(e.target.value)}
        />
        <Field
          className={styles.collapseField}
          label="Collapse first (hops)"
          type="number"
          min={COLLAPSE_HOPS.min}
          max={COLLAPSE_HOPS.max}
          step={1}
          value={nearInput}
          onChange={(e) => typeNear(e.target.value)}
        />
        <Field
          className={styles.collapseField}
          label="Collapse last (hops)"
          type="number"
          min={COLLAPSE_HOPS.min}
          max={COLLAPSE_HOPS.max}
          step={1}
          value={farInput}
          onChange={(e) => typeFar(e.target.value)}
        />
        <Field
          className={styles.searchField}
          label="Highlight"
          placeholder="IP, network, AS, city"
          maxLength={MAX_HIGHLIGHT_LENGTH}
          value={query}
          onChange={(e) => change({ highlight: e.target.value })}
        />
        <div className={styles.toolbarGroup}>
          <Button
            size="sm"
            variant={group ? 'primary' : 'secondary'}
            aria-pressed={group}
            onClick={() => {
              change({ group: !group, open: [] })
              setSelection(null)
            }}
          >
            Group by network
          </Button>
          <Button
            size="sm"
            variant="secondary"
            aria-label="Zoom out"
            disabled={zoom === 0}
            onClick={() => change({ zoom: Math.max(0, zoom - 1) })}
          >
            −
          </Button>
          <Button
            size="sm"
            variant="secondary"
            aria-label="Fit to width"
            disabled={zoom === 0}
            onClick={() => change({ zoom: 0 })}
          >
            Fit
          </Button>
          <Button
            size="sm"
            variant="secondary"
            aria-label="Zoom in"
            disabled={zoom === ZOOM_STEPS.length - 1}
            onClick={() => change({ zoom: Math.min(ZOOM_STEPS.length - 1, zoom + 1) })}
          >
            +
          </Button>
          <Button
            size="sm"
            variant={view === 'text' ? 'primary' : 'secondary'}
            aria-pressed={view === 'text'}
            onClick={() => change({ text: view !== 'text' })}
          >
            Text
          </Button>
          {onCopyLink ? (
            <Button size="sm" variant="secondary" onClick={onCopyLink}>
              {linkCopied ? 'Link copied' : 'Copy link'}
            </Button>
          ) : null}
        </div>
      </div>

      {rounds && onSelectRound ? (
        <PathTimeStrip
          rounds={rounds}
          selectedId={selectedRoundId}
          lossRatio={thresholds.lossRatio}
          onSelect={onSelectRound}
          changes={changes}
        />
      ) : null}

      <div className={styles.view}>
        <div className={styles.main}>
          {view === 'text' ? (
            <pre className={styles.text} aria-label="Traceroute text for each vantage" tabIndex={0}>
              {shown.map(tracerouteText).join('\n\n')}
            </pre>
          ) : (
            <>
              <p className={styles.hint} data-path-graph-scroll-hint>
                {fitLabel}. Hover or focus a hop for details, select it to trace the paths through
                it.
                {overlay.data?.truncated
                  ? ' This test runs on more agents than one view holds.'
                  : ''}
              </p>
              {graph.shownResponders < graph.totalResponders ? (
                <p className={styles.hint} role="note" aria-label="Path graph coverage">
                  Graph shows {graph.shownResponders} representative responders of{' '}
                  {graph.totalResponders}. Lossiest and slowest branches are kept; the hop table
                  lists every responder.
                </p>
              ) : null}
              <div className={styles.canvasFrame}>
                <div
                  ref={canvasRef}
                  className={styles.canvas}
                  data-path-graph-scroll
                  role="region"
                  aria-label="Path graph"
                  tabIndex={-1}
                  onKeyDown={(e) => e.key === 'Escape' && select(null)}
                >
                  <PathOverlayGraph
                    target={target}
                    graph={graph}
                    size={size}
                    slots={slots}
                    thresholds={thresholds}
                    metric={metric}
                    showLabels={colW >= LABEL_MIN_COLUMN}
                    colW={colW}
                    selection={selection}
                    onSelect={select}
                    onExpand={expand}
                    matches={matches}
                    vantageLabels={vantageLabels}
                    owned={owned}
                    geoDoubts={geoDoubts}
                    edgeNotes={edgeNotes}
                    nodeNotes={nodeNotes}
                    tipLayer={tipLayer}
                  />
                </div>
                <div ref={setTipLayer} className={styles.tipLayer} data-path-graph-cards />
              </div>
            </>
          )}
        </div>

        <div className={styles.below}>
          <section className={styles.details} aria-label="Path details">
            {selectedNode ? (
              <NodeDetails
                node={selectedNode}
                metric={metric}
                vantageLabels={vantageLabels}
                ms={ms}
                pct={pct}
                onClear={() => select(null)}
                onExpand={(key) => {
                  expand(key)
                  setSelection(null)
                }}
                onFocusVantage={onFocusVantage}
                owned={selectedNode.ip ? owned?.get(selectedNode.ip) : undefined}
                conflict={conflicts.find((c) => c.far.ip === selectedNode.ip)}
                km={km}
              />
            ) : selectedEdge ? (
              <EdgeDetails
                edge={selectedEdge}
                from={byID.get(selectedEdge.from)}
                to={byID.get(selectedEdge.to)}
                nodeName={nodeName}
                vantageLabels={vantageLabels}
                ms={ms}
                onClear={() => select(null)}
              />
            ) : (
              <section className={styles.detailsSection} aria-label="Where it breaks">
                <h3 className={styles.detailsHeading}>Where it breaks</h3>
                {findings.lossOrigin ? (
                  <p className={styles.detailsText}>
                    Loss starts at <strong>{nodeName(findings.lossOrigin)}</strong>
                    {findings.lossOrigin.network
                      ? ` (${networkName(findings.lossOrigin.network)})`
                      : ''}
                    : {pct(lossOf(findings.lossOrigin).ratio)} of probes lost there
                    {lossOf(findings.lossOrigin).kind === 'forwarding' ? ' and after it' : ''}.
                  </p>
                ) : (
                  <p className={styles.detailsText}>
                    No hop loses {lossPct}% or more on the way to the target.
                  </p>
                )}
                {findings.biggestJump ? (
                  <p className={styles.detailsText}>
                    The biggest delay step is{' '}
                    <strong>+{ms(findings.biggestJump.delayMs ?? 0)}</strong> between{' '}
                    {nodeName(byID.get(findings.biggestJump.from))} and{' '}
                    {nodeName(byID.get(findings.biggestJump.to))}.
                  </p>
                ) : (
                  <p className={styles.detailsText}>No link adds {delayMs} ms or more.</p>
                )}
                {findings.unreached.length > 0 ? (
                  <p className={styles.detailsText}>
                    Stopped before the target:{' '}
                    {findings.unreached.map((v) => vantageLabels.get(v) ?? v).join(', ')}.
                  </p>
                ) : null}
                {findings.loops.map((node) =>
                  (node.loops ?? []).map((loop) => (
                    <p key={`${node.id}:${loop.vantage}`} className={styles.detailsText}>
                      Routing loop: the route from {vantageLabels.get(loop.vantage) ?? loop.vantage}{' '}
                      comes back to <strong>{nodeName(node)}</strong> at hops {loop.ttls.join(', ')}
                      .
                    </p>
                  )),
                )}
                {conflicts.map((c) => (
                  <p key={`geo:${c.far.ip}`} className={styles.detailsText}>
                    Location check: {c.far.ip} is placed in {c.far.place}, {km(c.distanceKm)} from{' '}
                    {c.near.ip} in {c.near.place}, yet answered in {ms(c.far.rttMs)}. Light in fibre
                    needs at least {ms(c.minimumMs)} for that round trip, so one of the two
                    locations is wrong (an anycast address often is).
                  </p>
                ))}
                {quotes.remarks.map((r) => (
                  <p key={`dscp:${r.vantage}`} className={styles.detailsText}>
                    DSCP re-marked: the probes from {vantageLabels.get(r.vantage) ?? r.vantage} left
                    as {dscpWords(r.sent)}
                    {r.from ? `; ${r.from} still received ${dscpWords(r.sent)}, and` : ', and'}{' '}
                    {r.at} received {dscpWords(r.seen)}.
                  </p>
                ))}
                {quotes.translations.map((t) => (
                  <p key={`nat:${t.vantage}`} className={styles.detailsText}>
                    NAT: {t.from ? `between ${t.from} and ${t.at}` : `before ${t.at}`}, the probes
                    from {vantageLabels.get(t.vantage) ?? t.vantage} were translated from{' '}
                    {t.original} to {t.translated}.
                  </p>
                ))}
                {quotes.limits.map((l) => (
                  <p key={`mtu:${l.vantage}:${l.router}`} className={styles.detailsText}>
                    {mtuLimitWords(l, vantageLabels.get(l.vantage) ?? l.vantage)}
                  </p>
                ))}
                {quotes.results.map((m) => {
                  const words = mtuResultWords(m, vantageLabels.get(m.vantage) ?? m.vantage)
                  return words ? (
                    <p key={`pmtu:${m.vantage}`} className={styles.detailsText}>
                      {words}
                    </p>
                  ) : null
                })}
                {findings.tunnels.map((edge) => (
                  <p key={edge.id} className={styles.detailsText}>
                    Inferred MPLS tunnel between {nodeName(byID.get(edge.from))} and{' '}
                    {nodeName(byID.get(edge.to))}: routers inside it do not show up in a traceroute.
                  </p>
                ))}
                {mine
                  .filter((o) => o.state === 'problem')
                  .map((o) => (
                    <p key={o.ip} className={styles.detailsText}>
                      Your device{' '}
                      <span className={o.name ? undefined : styles.mono}>{deviceName(o)}</span> at{' '}
                      <span className={styles.mono}>{o.ip}</span>: {o.summary.toLowerCase()}.
                    </p>
                  ))}
                {ways ? <EachWay ways={ways} items={items} /> : null}
                <h3 className={styles.detailsHeading}>Vantages</h3>
                <table className={styles.vantageTable}>
                  <thead>
                    <tr>
                      <th scope="col">From</th>
                      <th scope="col">Round</th>
                      <th scope="col">Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((i) => (
                      <tr key={i.vantage}>
                        <td>{vantageLabels.get(i.vantage)}</td>
                        <td>
                          <DateTime value={i.observed_at} />
                        </td>
                        <td>{i.path.destination_reached ? 'reached' : 'not reached'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )}
          </section>
          {view === 'graph' ? (
            <ul className={styles.legend} aria-label="Legend">
              {networks
                .filter((n) => n.slot > 0)
                .map((n) => (
                  <li key={n.key} className={styles.legendItem}>
                    <span
                      className={`${styles.swatch} ${styles[`swatchSlot${n.slot}`]}`}
                      aria-hidden="true"
                    />
                    {n.name}
                  </li>
                ))}
              {networks.some((n) => n.slot === 0) ? (
                <li className={styles.legendItem}>
                  <span className={`${styles.swatch} ${styles.swatchSlot0}`} aria-hidden="true" />
                  Other networks
                </li>
              ) : null}
              <li className={styles.legendItem}>
                <span className={`${styles.swatch} ${styles.swatchNone}`} aria-hidden="true" />
                No network (private or unnamed)
              </li>
              {changes.size > 0 ? (
                <li className={styles.legendItem}>
                  Dot over a round: its route changed from the round before
                </li>
              ) : null}
              {findings.loops.length > 0 ? (
                <li className={styles.legendItem}>Red link with “loop”: routing loop</li>
              ) : null}
              {quotes.remarks.length > 0 ? (
                <li className={styles.legendItem}>
                  &ldquo;DSCP&rdquo; on a link: the probes&apos; marking changed there
                </li>
              ) : null}
              {quotes.translations.length > 0 ? (
                <li className={styles.legendItem}>
                  &ldquo;NAT&rdquo; on a link: the probes&apos; source address changed there
                </li>
              ) : null}
              {quotes.limits.length > 0 ? (
                <li className={styles.legendItem}>
                  &ldquo;MTU&rdquo; on a link: the largest packet it carries
                </li>
              ) : null}
              {findings.tunnels.length > 0 ? (
                <li className={styles.legendItem}>
                  “MPLS” on a link: inferred MPLS tunnel, hidden routers inside
                </li>
              ) : null}
              {mine.length > 0 ? (
                <li className={styles.legendItem}>
                  <span className={`${styles.swatch} ${styles.swatchDevice}`} aria-hidden="true" />
                  Square: your device
                </li>
              ) : null}
              {mine.some((o) => o.state === 'problem') ? (
                <li className={styles.legendItem}>
                  <span
                    className={`${styles.swatch} ${styles.swatchDeviceProblem}`}
                    aria-hidden="true"
                  />
                  Amber ring: interface errors rising or at {NEAR_CAPACITY_PCT}% or more
                </li>
              ) : null}
              <li className={styles.legendItem}>
                Red ring and “!”: forwarding loss at or above {lossPct}%
              </li>
              <li className={styles.legendItem}>
                Amber link with “+ms”: adds {delayMs} ms or more
              </li>
              <li className={styles.legendItem}>
                Dotted link with a number: hops that did not answer
              </li>
              <li className={styles.legendItem}>“✕”: the trace stopped before the target</li>
              <li className={styles.legendItem}>Thicker links are shared by more vantages</li>
              <li className={styles.legendItem}>“M”: answered with an MPLS label stack</li>
            </ul>
          ) : null}
        </div>
      </div>
    </div>
  )
}

function NodeDetails({
  node,
  metric,
  vantageLabels,
  ms,
  pct,
  onClear,
  onExpand,
  onFocusVantage,
  owned,
  conflict,
  km,
}: {
  node: OverlayNode
  metric: DelayMetric
  vantageLabels: ReadonlyMap<string, string>
  ms: (v: number) => string
  pct: (r: number) => string
  onClear: () => void
  onExpand: (key: string) => void
  onFocusVantage?: (vantage: string) => void
  /** Set when this hop is one of the tenant's own interfaces. */
  owned?: OwnedInterface
  /** Set when this hop answered faster than its location allows. */
  conflict?: GeoConflict
  km: (v: number) => string
}) {
  const geo = node.measures.find((m) => m.node.geo)?.node.geo
  const labels = Array.from(
    new Set(node.measures.flatMap((m) => (m.node.mpls ?? []).map((l) => l.label))),
  )
  const title =
    node.kind === 'source' && node.sharedBy
      ? `${node.label} in ${node.sharedBy}`
      : node.kind === 'source'
        ? (vantageLabels.get(node.vantages[0]) ?? node.label)
        : node.kind === 'group' && node.end
          ? `${node.end === 'near' ? 'First' : 'Last'} ${node.members?.length ?? 0} hops, collapsed`
          : node.kind === 'group'
            ? `${networkName(node.network)} · ${node.members?.length ?? 0} hops`
            : (node.hostname ?? node.ip ?? node.label)
  return (
    <section className={styles.detailsSection} aria-label="Selected hop">
      <h3 className={styles.detailsHeading}>{title}</h3>
      <dl className={styles.facts}>
        {node.kind === 'source' && node.sharedBy ? (
          <>
            <dt>Vantages</dt>
            <dd>{node.vantages.map((v) => vantageLabels.get(v) ?? v).join(', ')}</dd>
          </>
        ) : null}
        {node.ip ? (
          <>
            <dt>Address</dt>
            <dd className={styles.mono}>{node.ip}</dd>
          </>
        ) : null}
        {node.network ? (
          <>
            <dt>Network</dt>
            <dd>{networkName(node.network)}</dd>
            {node.network.prefix ? (
              <>
                <dt>Prefix</dt>
                <dd className={styles.mono}>{node.network.prefix}</dd>
              </>
            ) : null}
            {node.network.ixp ? (
              <>
                <dt>Exchange</dt>
                <dd>{node.network.ixp}</dd>
              </>
            ) : null}
          </>
        ) : node.kind === 'hop' ? (
          <>
            <dt>Network</dt>
            <dd>No network (private or unnamed)</dd>
          </>
        ) : null}
        {geo ? (
          <>
            <dt>Location</dt>
            <dd>{[geo.city, geo.country].filter(Boolean).join(', ')}</dd>
          </>
        ) : node.network?.country ? (
          // A registry's country says where the address block is registered,
          // not where the router is.
          <>
            <dt>Registered in</dt>
            <dd>{node.network.country}</dd>
          </>
        ) : null}
        {node.sent > 0 ? (
          <>
            <dt>Answered</dt>
            <dd>
              {node.received} of {node.sent} probes
            </dd>
          </>
        ) : null}
        {node.sent > 0 ? (
          <>
            <dt>{lossOf(node).kind === 'forwarding' ? 'Forwarding loss' : 'Loss'}</dt>
            <dd>{pct(lossOf(node).ratio)}</dd>
          </>
        ) : null}
        {labels.length > 0 ? (
          <>
            <dt>MPLS</dt>
            <dd className={styles.mono}>{labels.join(', ')}</dd>
          </>
        ) : null}
        {node.measures.find((m) => m.node.quoted_tos !== undefined) ? (
          <>
            <dt>DSCP received</dt>
            <dd>
              {dscpWords(
                dscpOf(
                  node.measures.find((m) => m.node.quoted_tos !== undefined)?.node.quoted_tos ?? 0,
                ),
              )}
            </dd>
          </>
        ) : null}
        {node.measures.find((m) => m.node.quoted_source) ? (
          <>
            <dt>Source received</dt>
            <dd className={styles.mono}>
              {node.measures.find((m) => m.node.quoted_source)?.node.quoted_source}
            </dd>
          </>
        ) : null}
        {conflict ? (
          <>
            <dt>Location check</dt>
            <dd>
              Answered in {ms(conflict.far.rttMs)}, but {km(conflict.distanceKm)} from{' '}
              {conflict.near.ip} needs at least {ms(conflict.minimumMs)}: a location is wrong
            </dd>
          </>
        ) : null}
        {(node.loops ?? []).map((loop) => (
          <Fragment key={loop.vantage}>
            <dt>Routing loop</dt>
            <dd>
              {vantageLabels.get(loop.vantage) ?? loop.vantage} comes back here at hops{' '}
              {loop.ttls.join(', ')}
            </dd>
          </Fragment>
        ))}
        {owned ? (
          <>
            <dt>Your device</dt>
            <dd className={owned.name ? undefined : styles.mono}>{deviceName(owned)}</dd>
            {owned.name ? (
              <>
                <dt>Registry ID</dt>
                <dd className={styles.mono}>{owned.entityId}</dd>
              </>
            ) : null}
            {owned.interfaceId ? (
              <>
                <dt>Interface</dt>
                <dd className={styles.mono}>{owned.interfaceId}</dd>
              </>
            ) : null}
            <dt>Interface health</dt>
            <dd>{owned.summary}</dd>
            {owned.utilisation.map((u) => (
              <Fragment key={u.metric}>
                <dt>Utilisation, {u.metric}</dt>
                <dd>{u.percent}</dd>
              </Fragment>
            ))}
          </>
        ) : null}
      </dl>
      {node.measures.length > 0 ? (
        <table className={styles.vantageTable}>
          <caption className={styles.detailsText}>Seen from</caption>
          <thead>
            <tr>
              <th scope="col">Vantage</th>
              <th scope="col">Hop</th>
              <th scope="col">{metric === 'min' ? 'Min' : metric === 'avg' ? 'Avg' : 'Max'}</th>
              <th scope="col">Answered</th>
            </tr>
          </thead>
          <tbody>
            {node.measures.map((m) => (
              <tr key={`${m.vantage}:${m.ttl}:${m.node.ip}`}>
                <td>{vantageLabels.get(m.vantage) ?? m.vantage}</td>
                <td>{m.ttl}</td>
                <td>{m.node.received > 0 ? ms(rttOf(m.node, metric)) : '—'}</td>
                <td>
                  {m.node.received}/{m.node.sent}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {node.network?.sources && node.network.sources.length > 0 ? (
        <p className={styles.detailsText}>Network data: {node.network.sources.join(', ')}.</p>
      ) : null}
      <div className={styles.toolbarGroup}>
        {node.kind === 'group' && (node.end || node.networkKey) ? (
          <Button
            size="sm"
            variant="secondary"
            onClick={() => onExpand(node.end ? `end:${node.end}` : (node.networkKey as string))}
          >
            Show each hop
          </Button>
        ) : null}
        {node.kind === 'source' && node.vantages.length === 1 && onFocusVantage ? (
          <Button size="sm" variant="secondary" onClick={() => onFocusVantage(node.vantages[0])}>
            Open this vantage's rounds
          </Button>
        ) : null}
        <Button size="sm" variant="secondary" onClick={onClear}>
          Clear selection
        </Button>
      </div>
    </section>
  )
}

function EdgeDetails({
  edge,
  from,
  to,
  nodeName,
  vantageLabels,
  ms,
  onClear,
}: {
  edge: OverlayEdge
  from?: OverlayNode
  to?: OverlayNode
  nodeName: (n?: OverlayNode) => string
  vantageLabels: ReadonlyMap<string, string>
  ms: (v: number) => string
  onClear: () => void
}) {
  const what = edge.loopBack
    ? 'A routing loop: this link leads back to an address the route already passed.'
    : edge.kind === 'unreached'
      ? 'The trace stopped here, before the target.'
      : edge.kind === 'gap'
        ? edge.missingHops === undefined
          ? 'Hops between these two did not answer; how many is unknown.'
          : `${edge.missingHops} ${edge.missingHops === 1 ? 'hop' : 'hops'} between these two did not answer.`
        : 'These two answered at consecutive hops.'
  return (
    <section className={styles.detailsSection} aria-label="Selected link">
      <h3 className={styles.detailsHeading}>
        {nodeName(from)} → {nodeName(to)}
      </h3>
      <p className={styles.detailsText}>{what}</p>
      <dl className={styles.facts}>
        {edge.delayMs !== undefined ? (
          <>
            <dt>Adds</dt>
            <dd>{ms(edge.delayMs)}</dd>
          </>
        ) : null}
        {edge.mplsTunnel ? (
          <>
            <dt>MPLS</dt>
            <dd>
              Inferred tunnel: the far end quoted TTL {edge.mplsTunnel.toQuotedTTL} after{' '}
              {edge.mplsTunnel.fromQuotedTTL} at the near end, so MPLS routers that do not answer
              traceroute likely sit inside
            </dd>
          </>
        ) : null}
        <dt>Traced from</dt>
        <dd>{edge.vantages.map((v) => vantageLabels.get(v) ?? v).join(', ')}</dd>
      </dl>
      <div className={styles.toolbarGroup}>
        <Button size="sm" variant="secondary" onClick={onClear}>
          Clear selection
        </Button>
      </div>
    </section>
  )
}

/** EachWay compares a two-way agent test's directions: hops, the networks
 * each crosses, and whether the route back mirrors the route out. */
function EachWay({
  ways,
  items,
}: {
  ways: NonNullable<ReturnType<typeof eachWay>>
  items: PathOverlayItem[]
}) {
  const out = items.find((i) => i.direction === 'forward')
  const back = items.find((i) => i.direction === 'reverse')
  const line = (item: PathOverlayItem | undefined, way: WayRoute) => (
    <p className={styles.detailsText}>
      <strong>{item ? directionLabel(item) : ''}</strong>: {way.hops}{' '}
      {way.hops === 1 ? 'hop' : 'hops'}
      {way.networks.length > 0 ? `, through ${way.networks.map((n) => n.name).join(', ')}` : ''}
      {way.reached ? '' : ', stopped before the agent'}.
    </p>
  )
  return (
    <section aria-label="Each way" data-path-each-way>
      <h3 className={styles.detailsHeading}>Each way</h3>
      {line(out, ways.forward)}
      {line(back, ways.reverse)}
      {ways.symmetric === undefined ? null : (
        <p className={styles.detailsText}>
          {ways.symmetric
            ? 'The route back crosses the same networks in reverse.'
            : 'The route back crosses different networks: routing differs each way.'}
        </p>
      )}
    </section>
  )
}
