// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Fragment, useEffect, useId, useMemo, useRef, useState } from 'react'
import { createPortal, flushSync } from 'react-dom'
import styles from './PathOverlay.module.css'
import { Button, ErrorState, Field, LoadingState, Modal, Select } from '../components'
import { usePathOverlay, type PathOverlayItem, type PathSnapshot } from '../api/paths'
import { PathTimeStrip } from './PathTimeStrip'
import {
  analyzeOverlay,
  eachWay,
  lossOf,
  networkName,
  rttOf,
  tracerouteText,
  type DelayMetric,
  type OverlayEdge,
  type OverlayNode,
} from './pathOverlay'
import { PathOverlayGraph, type OverlaySelection, type OverlayThresholds } from './PathOverlayGraph'
import { useI18n } from '../i18n/useI18n'
import {
  LABEL_MIN_COLUMN,
  directionLabel,
  measureFormat,
  networkSlots,
  nodeName,
  overlayLayout,
  vantageLabelsOf,
} from './pathOverlayModel'
import { PathLegend, WhereItBreaks } from './PathFindings'
import { PathSnapshotDocument, type PathSnapshotDocumentProps } from './PathSnapshotDocument'
import { readOnlyMarkup, snapshotDocument, snapshotStyles } from './pathSnapshotFile'
import { redactForSharing, sharedTarget, unnamedNetwork } from './pathRedact'
import { downloadFile, safeFileName } from './pathCsv'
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
import { deviceName, ownedOnGraph, type OwnedInterface } from './ownedInterfaces'
import { roundChanges } from './routeChanges'
import { geoConflicts, type GeoConflict } from './geoLatency'
import { dscpOf, dscpWords, quoteFindings, quoteNotes } from './pathQuotes'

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
  /** The test's name, for a downloaded snapshot that keeps internal names. */
  testName?: string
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
  testName,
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
  // On a phone the controls would fill the screen before the drawing comes.
  const [controlsOpen, setControlsOpen] = useState(false)
  const controlsID = useId()
  // The snapshot dialog, and the snapshot drawn once, off screen, to be saved.
  const [snapshotOpen, setSnapshotOpen] = useState(false)
  const [hideNames, setHideNames] = useState(true)
  const [capture, setCapture] = useState<{
    host: HTMLElement
    props: PathSnapshotDocumentProps
  } | null>(null)
  const hideHint = useId()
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
  const vantageLabels = useMemo(() => vantageLabelsOf(items), [items])

  // Colour slots come from every vantage, so filtering never repaints a network.
  const networks = useMemo(() => networkSlots(items, metric), [items, metric])
  const slots = useMemo(() => new Map(networks.map((n) => [n.key, n.slot])), [networks])

  const shown = useMemo(
    () => (show === 'all' ? items : items.filter((i) => i.vantage === show)),
    [items, show],
  )
  const { graph, size, colW, narrow } = useMemo(
    () =>
      overlayLayout(
        shown,
        {
          metric,
          group,
          collapseNear: options.collapseNear,
          collapseFar: options.collapseFar,
          vantages: options.vantages,
          zoom,
        },
        expanded,
        canvasWidth,
        selectedIp,
      ),
    [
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
    ],
  )
  const findings = useMemo(() => analyzeOverlay(graph, thresholds), [graph, thresholds])
  // How each of the page vantage's rounds changed from the one before.
  const changes = useMemo(() => roundChanges(rounds ?? []), [rounds])
  // Located hops that answered faster than light allows from an earlier one.
  const conflicts = useMemo(() => geoConflicts(shown), [shown])
  const geoDoubts = useMemo(() => new Set(conflicts.map((c) => c.far.ip)), [conflicts])
  // What the routers' quotes and the path-MTU probe say: DSCP re-marked,
  // source translated, a link that refused a larger packet.
  const quotes = useMemo(() => quoteFindings(shown), [shown])
  const { edgeNotes, nodeNotes } = useMemo(() => quoteNotes(graph, quotes), [graph, quotes])
  // The tenant's own interfaces among the hops on the graph (collapsed ones
  // included), problems first.
  const mine = useMemo(() => ownedOnGraph(graph, owned), [graph, owned])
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
  const { ms, pct, km } = measureFormat(locale)

  /** What the snapshot shows: the rounds on screen, with private addresses
   * and internal names hidden when the reader asked for that. */
  function snapshotProps(hidden: boolean, madeAt: Date): PathSnapshotDocumentProps {
    if (!hidden) return { items, shown, options, target, testName, owned, hidden, madeAt }
    const shared = redactForSharing(items).items
    const sharedShown = shared.filter((_, i) => show === 'all' || items[i].vantage === show)
    return {
      items: shared,
      shown: sharedShown,
      options,
      target: sharedTarget(sharedShown),
      hidden,
      madeAt,
    }
  }

  /** Draws the snapshot off screen with the same components as the view,
   * reads it back as markup and hands the browser one HTML file to save. */
  function downloadSnapshot() {
    const props = snapshotProps(hideNames, new Date())
    const host = document.createElement('div')
    flushSync(() => setCapture({ host, props }))
    const markup = readOnlyMarkup(host)
    flushSync(() => setCapture(null))
    const newest =
      props.shown
        .map((i) => i.observed_at)
        .sort()
        .at(-1) ?? ''
    const stamp = newest.replace(/[-:]/g, '').replace(/\.\d+/, '')
    downloadFile(
      safeFileName('html', 'path-snapshot', props.target, stamp),
      'text/html;charset=utf-8',
      snapshotDocument({
        title: `Path to ${props.target}`,
        styles: snapshotStyles(document, markup),
        markup,
      }),
    )
    setSnapshotOpen(false)
  }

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
  const fitLabel =
    zoom > 0
      ? `Zoom ${Math.round(ZOOM_STEPS[zoom] * 100)}%`
      : size.width > canvasWidth + 1
        ? 'Longer than this screen: swipe the drawing sideways'
        : 'Fitted to width'

  return (
    <div className={styles.overlay} data-path-overlay>
      <div className={styles.toolbarToggle}>
        <Button
          size="sm"
          aria-expanded={controlsOpen}
          aria-controls={controlsID}
          onClick={() => setControlsOpen((now) => !now)}
        >
          View options
        </Button>
      </div>
      <div
        id={controlsID}
        className={styles.toolbar}
        data-open={controlsOpen || undefined}
        role="group"
        aria-label="Path view controls"
      >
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
          <Button size="sm" variant="secondary" onClick={() => setSnapshotOpen(true)}>
            Download snapshot
          </Button>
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
                    narrow={narrow}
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
              <WhereItBreaks
                model={{
                  findings,
                  byID,
                  conflicts,
                  quotes,
                  mine,
                  ways,
                  items,
                  shown,
                  vantageLabels,
                }}
                lossPct={lossPct}
                delayMs={delayMs}
              />
            )}
          </section>
          {view === 'graph' ? (
            <PathLegend
              networks={networks}
              findings={findings}
              quotes={quotes}
              mine={mine}
              routeChanges={changes.size > 0}
              lossPct={lossPct}
              delayMs={delayMs}
            />
          ) : null}
        </div>
      </div>
      <Modal
        open={snapshotOpen}
        onClose={() => setSnapshotOpen(false)}
        title="Download a snapshot"
        footer={
          <>
            <Button onClick={() => setSnapshotOpen(false)}>Cancel</Button>
            <Button variant="primary" onClick={downloadSnapshot}>
              Download
            </Button>
          </>
        }
      >
        <div className={styles.snapshotDialog}>
          <p className={styles.detailsText}>
            A read-only file of this view: the graph, Where it breaks, and each vantage&apos;s hops
            and traceroute text. Your browser makes it and saves it to your computer; nothing is
            uploaded, and opening the file fetches nothing. Attach it to a provider&apos;s ticket,
            or print it to PDF.
          </p>
          <label className={styles.snapshotOption}>
            <input
              type="checkbox"
              checked={hideNames}
              aria-describedby={hideHint}
              onChange={(e) => setHideNames(e.target.checked)}
            />
            <span>Hide private addresses and internal names</span>
          </label>
          <p id={hideHint} className={styles.hint}>
            Private, carrier-NAT and local addresses become private-1, private-2 and so on, agents
            become Vantage 1, Vantage 2, and the test&apos;s name and your devices are left out.
            Public hops and every measurement stay.
          </p>
        </div>
      </Modal>
      {capture ? createPortal(<PathSnapshotDocument {...capture.props} />, capture.host) : null}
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
            <dd>{unnamedNetwork(node.ip)}</dd>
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
