// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { createPortal } from 'react-dom'
import styles from './PathOverlay.module.css'
import {
  lossOf,
  networkName,
  rttOf,
  type DelayMetric,
  type OverlayEdge,
  type OverlayGraph,
  type OverlayNode,
} from './pathOverlay'
import { unnamedNetwork } from './pathRedact'
import type { OverlaySize } from './pathOverlayLayout'
import { deviceName, type OwnedInterface } from './ownedInterfaces'
import { useI18n } from '../i18n/useI18n'
import { formatPercentValue, formatUnit } from '../i18n/number'

export type OverlaySelection = { kind: 'node'; id: string } | { kind: 'edge'; id: string }

export interface OverlayThresholds {
  lossRatio: number
  delayMs: number
}

interface Band {
  key: string
  slot: number
  x: number
  y: number
  width: number
  height: number
  label: string
  labelWidth?: number
}

const HOP_R = 7
const BAND_PAD_X = 18
const BAND_PAD_TOP = 26
const BAND_PAD_BOTTOM = 14

function edgePath(points: Array<[number, number]>) {
  if (points.length < 2) return ''
  let [x0, y0] = points[0]
  let d = `M ${x0} ${y0}`
  for (let i = 1; i < points.length; i++) {
    const [x1, y1] = points[i]
    const dx = (x1 - x0) / 2
    d += ` C ${x0 + dx} ${y0} ${x1 - dx} ${y1} ${x1} ${y1}`
    x0 = x1
    y0 = y1
  }
  return d
}

function midpoint(points: Array<[number, number]>): [number, number] {
  if (points.length === 0) return [0, 0]
  const i = Math.max(0, Math.floor((points.length - 1) / 2))
  const a = points[i]
  const b = points[Math.min(points.length - 1, i + 1)]
  return [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2]
}

const LOOP_DIP = 30

/** A link that runs back against the route (the return of a routing loop)
 * curves below it, so the loop reads as a loop instead of retracing the
 * link out. Other links keep their routed shape. */
function edgeShape(edge: OverlayEdge): { d: string; label: [number, number] } {
  const first = edge.points[0]
  const last = edge.points[edge.points.length - 1]
  if (edge.loopBack && first && last && last[0] <= first[0]) {
    const [x1, y1] = first
    const [x2, y2] = last
    // Leave each router toward the middle, clear of its label below it.
    const inset = (x1 - x2) * 0.35
    return {
      d: `M ${x1} ${y1} C ${x1 - inset} ${y1 + LOOP_DIP}, ${x2 + inset} ${y2 + LOOP_DIP}, ${x2} ${y2}`,
      label: [(x1 + x2) / 2, (y1 + y2) / 2 + LOOP_DIP * 0.75],
    }
  }
  return { d: edgePath(edge.points), label: midpoint(edge.points) }
}

/** Bands outline each run of hops one network holds (joined by links). */
function networkBands(graph: OverlayGraph, slots: ReadonlyMap<string, number>): Band[] {
  const byID = new Map(graph.nodes.map((n) => [n.id, n]))
  const parent = new Map<string, string>()
  const find = (id: string): string => {
    let root = id
    while (parent.get(root) !== root) root = parent.get(root) as string
    parent.set(id, root)
    return root
  }
  // The target has its own label, and one hop is named by its colour and the
  // legend: a band only outlines a run of two or more hops.
  for (const n of graph.nodes) if (n.kind === 'hop' && n.networkKey) parent.set(n.id, n.id)
  for (const e of graph.edges) {
    const a = byID.get(e.from)
    const c = byID.get(e.to)
    // A band spans a network's stretch of the route, silent gaps included.
    if (
      e.kind !== 'unreached' &&
      a &&
      c &&
      parent.has(a.id) &&
      parent.has(c.id) &&
      a.networkKey === c.networkKey
    ) {
      parent.set(find(a.id), find(c.id))
    }
  }
  const members = new Map<string, OverlayNode[]>()
  for (const id of parent.keys()) {
    const root = find(id)
    members.set(root, [...(members.get(root) ?? []), byID.get(id) as OverlayNode])
  }
  const bands: Band[] = []
  for (const group of members.values()) {
    if (group.length < 2) continue
    const key = group[0].networkKey as string
    const xs = group.map((n) => n.x)
    const ys = group.map((n) => n.y)
    const x = Math.min(...xs) - BAND_PAD_X
    const y = Math.min(...ys) - BAND_PAD_TOP
    bands.push({
      key,
      slot: slots.get(key) ?? 0,
      x,
      y,
      width: Math.max(...xs) + BAND_PAD_X - x,
      height: Math.max(...ys) + BAND_PAD_BOTTOM - y,
      label: networkName(group[0].network),
    })
  }
  // A label may run past its band, but never into the next band beside it.
  for (const band of bands) {
    const next = bands
      .filter(
        (o) => o !== band && o.x > band.x && o.y < band.y + band.height && o.y + o.height > band.y,
      )
      .reduce((m, o) => Math.min(m, o.x), Infinity)
    band.labelWidth = Math.min(Math.max(band.width - 12, 180), next - band.x - 14)
  }
  return bands
}

function clip(text: string, width: number) {
  const max = Math.max(3, Math.floor(width / 6.4))
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

export interface PathOverlayGraphProps {
  /** The test's target, for the graph's accessible name. */
  target: string
  graph: OverlayGraph
  size: OverlaySize
  slots: ReadonlyMap<string, number>
  thresholds: OverlayThresholds
  metric: DelayMetric
  showLabels: boolean
  /** The names of the two ends stand above them. */
  narrow?: boolean
  colW: number
  selection: OverlaySelection | null
  onSelect: (selection: OverlaySelection | null) => void
  onExpand: (networkKey: string) => void
  /** Search: nodes that do not match are dimmed. Null means no search. */
  matches: ReadonlySet<string> | null
  vantageLabels: ReadonlyMap<string, string>
  /** The tenant's own interfaces on the path, by address. */
  owned?: ReadonlyMap<string, OwnedInterface>
  /** Addresses that answered faster than their location allows. */
  geoDoubts?: ReadonlySet<string>
  /** Short marks on links ("DSCP", "NAT", "MTU 1400"), by edge ID. */
  edgeNotes?: ReadonlyMap<string, readonly string[]>
  /** What happened at a hop, in words, by address. */
  nodeNotes?: ReadonlyMap<string, readonly string[]>
  /** Where hover cards render: a layer beside the scrolling canvas, so a card
   * reaches past a short graph instead of being cut off at its edge. */
  tipLayer?: HTMLElement | null
}

/** Where the graph's top-left corner sits in the card layer, and its width. */
interface TipOrigin {
  x: number
  y: number
  width: number
}

export function PathOverlayGraph({
  target,
  graph,
  size,
  slots,
  thresholds,
  metric,
  showLabels,
  narrow = false,
  colW,
  selection,
  onSelect,
  onExpand,
  matches,
  vantageLabels,
  owned,
  geoDoubts,
  edgeNotes,
  nodeNotes,
  tipLayer,
}: PathOverlayGraphProps) {
  const { locale } = useI18n()
  const svgRef = useRef<SVGSVGElement>(null)
  const [origin, setOrigin] = useState<TipOrigin>({ x: 0, y: 0, width: 0 })
  const [hover, setHover] = useState<OverlaySelection | null>(null)
  const byID = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph])
  const bands = useMemo(() => networkBands(graph, slots), [graph, slots])
  // One "loop" label per loop: on the link that runs back against the route,
  // or, when the layout drew none backwards, on the returning link itself.
  const loopLabels = useMemo(() => {
    const backward = (e: OverlayEdge) => {
      const first = e.points[0]
      const last = e.points[e.points.length - 1]
      return Boolean(first && last && last[0] <= first[0])
    }
    return new Set(
      graph.edges
        .filter(
          (e) =>
            e.loopBack &&
            (backward(e) ||
              !graph.edges.some(
                (o) => o.loopBack && o.from === e.to && o.to === e.from && backward(o),
              )),
        )
        .map((e) => e.id),
    )
  }, [graph])

  const active = useMemo(() => {
    if (!selection) return null
    const item =
      selection.kind === 'node'
        ? byID.get(selection.id)
        : graph.edges.find((e) => e.id === selection.id)
    return item ? new Set(item.vantages) : null
  }, [selection, byID, graph.edges])
  const touches = (vantages: string[]) => !active || vantages.some((v) => active.has(v))

  const ms = (v: number) => formatUnit(v, 'ms', locale, { maximumFractionDigits: v < 10 ? 1 : 0 })
  const pct = (r: number) => formatPercentValue(r * 100, locale, { maximumFractionDigits: 0 })

  function slotClass(node: OverlayNode) {
    if (!node.networkKey) return styles.noNetwork
    return styles[`slot${slots.get(node.networkKey) ?? 0}`]
  }

  /** The tenant's own interface at this hop, if the registry has it. */
  const mineAt = (node: OverlayNode) =>
    node.kind === 'hop' && node.ip ? owned?.get(node.ip) : undefined
  /** A collapsed network holding one of the tenant's interfaces that has a
   * problem keeps that problem visible. */
  const troubled = (node: OverlayNode) =>
    node.kind === 'group'
      ? (node.members ?? []).some((m) => m.ip && owned?.get(m.ip)?.state === 'problem')
      : mineAt(node)?.state === 'problem'

  function nodeAria(node: OverlayNode) {
    if (node.kind === 'source' && node.sharedBy)
      return `${node.label} starting in ${node.sharedBy}: ${node.vantages
        .map((v) => vantageLabels.get(v) ?? v)
        .join(', ')}`
    if (node.kind === 'source') return `Vantage ${node.label}`
    const parts = [
      node.kind === 'destination'
        ? `Target ${node.label} (destination)`
        : node.kind === 'group' && node.end
          ? `${node.label} collapsed at the ${node.end === 'near' ? 'start' : 'end'} of the route`
          : node.kind === 'group'
            ? `${node.label} in ${networkName(node.network)}`
            : `Hop ${node.label}`,
    ]
    if (node.ip && node.ip !== node.label) parts.push(node.ip)
    if (node.hostname) parts.push(node.hostname)
    if (node.kind !== 'group' && node.network) parts.push(networkName(node.network))
    const loss = lossOf(node)
    if (node.sent > 0 && (loss.kind === 'forwarding' || loss.ratio > 0)) {
      parts.push(`${pct(loss.ratio)} ${loss.kind === 'forwarding' ? 'forwarding loss' : 'loss'}`)
    }
    if (node.sent > 0) parts.push(`answered ${node.received} of ${node.sent} probes`)
    for (const loop of node.loops ?? [])
      parts.push(
        `routing loop: the route from ${vantageLabels.get(loop.vantage) ?? loop.vantage} comes back here at hops ${loop.ttls.join(', ')}`,
      )
    if (graph.edges.some((e) => e.to === node.id && e.mplsTunnel))
      parts.push('reached through an inferred MPLS tunnel')
    if (node.ip && geoDoubts?.has(node.ip))
      parts.push('its location does not fit its response time')
    if (node.ip) parts.push(...(nodeNotes?.get(node.ip) ?? []))
    const mine = mineAt(node)
    if (mine) parts.push(`your device ${deviceName(mine)}: ${mine.summary.toLowerCase()}`)
    else if (node.kind === 'group' && troubled(node))
      parts.push('holds one of your devices with an interface problem')
    parts.push(
      `traced from ${node.vantages.length} ${node.vantages.length === 1 ? 'vantage' : 'vantages'}`,
    )
    return parts.join(', ')
  }

  function keyDown(node: OverlayNode, event: KeyboardEvent) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      onSelect({ kind: 'node', id: node.id })
    } else if (event.key === 'Escape') {
      onSelect(null)
    }
  }

  const lossy = (n: OverlayNode) => n.sent > 0 && lossOf(n).ratio >= thresholds.lossRatio
  const slow = (e: OverlayEdge) => e.delayMs !== undefined && e.delayMs >= thresholds.delayMs
  const hovered = hover?.kind === 'node' ? byID.get(hover.id) : undefined
  const hoveredEdge =
    hover?.kind === 'edge' ? graph.edges.find((e) => e.id === hover.id) : undefined

  // A card in the layer is placed from where the graph sits in it, which
  // moves as the canvas scrolls.
  useLayoutEffect(() => {
    const svg = svgRef.current
    if (!hover || !tipLayer || !svg) return undefined
    const measure = () => {
      const s = svg.getBoundingClientRect()
      const l = tipLayer.getBoundingClientRect()
      setOrigin({ x: s.left - l.left, y: s.top - l.top, width: l.width })
    }
    measure()
    const scroller = svg.parentElement
    scroller?.addEventListener('scroll', measure, { passive: true })
    return () => scroller?.removeEventListener('scroll', measure)
  }, [hover, tipLayer])

  // A card opens beside its point, toward the side with more room, so one
  // near the graph's right edge stays inside the panel.
  const place = (x: number, y: number) => {
    const top = origin.y + y + 12
    return origin.width > 0 && origin.x + x > origin.width / 2
      ? { right: origin.width - (origin.x + x - 12), top }
      : { left: origin.x + x + 12, top }
  }
  const inLayer = (card: JSX.Element) => (tipLayer ? createPortal(card, tipLayer) : card)

  return (
    <>
      <svg
        ref={svgRef}
        className={styles.svg}
        width={size.width}
        height={size.height}
        role="group"
        aria-label={(() => {
          const sources = graph.nodes.filter((n) => n.kind === 'source').length
          const hops = graph.nodes.filter((n) => n.kind === 'hop' || n.kind === 'group').length
          return `Network path to ${target} from ${sources} ${sources === 1 ? 'vantage' : 'vantages'}: ${hops} hops on the graph`
        })()}
        data-path-overlay-graph
        data-path-graph
      >
        <g aria-hidden="true">
          {bands.map((band) => (
            <g key={`${band.key}:${band.x}:${band.y}`}>
              <rect
                className={`${styles.band} ${styles[`slot${band.slot}`]}`}
                x={band.x}
                y={band.y}
                width={band.width}
                height={band.height}
                rx={10}
              />
              <text className={styles.bandLabel} x={band.x + 8} y={band.y + 15}>
                {clip(band.label, band.labelWidth ?? band.width - 12)}
              </text>
            </g>
          ))}
        </g>

        <g aria-hidden="true">
          {graph.edges.map((edge) => {
            const { d } = edgeShape(edge)
            const dim =
              !touches(edge.vantages) ||
              (matches !== null && !matches.has(edge.from) && !matches.has(edge.to))
            const classes = [
              styles.edge,
              edge.kind === 'gap' ? styles.edgeGap : '',
              edge.kind === 'unreached' ? styles.edgeUnreached : '',
              slow(edge) ? styles.edgeSlow : '',
              edge.loopBack ? styles.edgeLoop : '',
              dim ? styles.dim : '',
            ]
            const width = 1.25 + Math.min(3, edge.vantages.length - 1) * 0.75
            return (
              <g key={edge.id}>
                <path className={classes.filter(Boolean).join(' ')} d={d} strokeWidth={width} />
                <path
                  className={styles.edgeHit}
                  d={d}
                  onMouseEnter={() => setHover({ kind: 'edge', id: edge.id })}
                  onMouseLeave={() =>
                    setHover((h) => (h?.kind === 'edge' && h.id === edge.id ? null : h))
                  }
                  onClick={() => onSelect({ kind: 'edge', id: edge.id })}
                />
              </g>
            )
          })}
        </g>

        <g aria-hidden="true">
          {graph.edges.map((edge) => {
            const text =
              edge.kind === 'unreached'
                ? '✕'
                : edge.kind === 'gap'
                  ? edge.missingHops === undefined
                    ? '?'
                    : String(edge.missingHops)
                  : [
                      loopLabels.has(edge.id) ? 'loop' : '',
                      edge.mplsTunnel ? 'MPLS' : '',
                      ...(edgeNotes?.get(edge.id) ?? []),
                      slow(edge) ? `+${ms(edge.delayMs ?? 0)}` : '',
                    ]
                      .filter(Boolean)
                      .join(' · ')
            if (!text) return null
            const [x, y] = edgeShape(edge).label
            const w = text.length * 6 + 10
            const dim = !touches(edge.vantages)
            return (
              <g key={`label:${edge.id}`} className={dim ? styles.dim : undefined}>
                <rect
                  className={[
                    styles.pill,
                    slow(edge) ? styles.pillSlow : '',
                    edge.mplsTunnel ? styles.pillTunnel : '',
                    loopLabels.has(edge.id) ? styles.pillLoop : '',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                  x={x - w / 2}
                  y={y - 8}
                  width={w}
                  height={16}
                  rx={8}
                />
                <text className={styles.pillText} x={x} y={y + 3.5} textAnchor="middle">
                  {text}
                </text>
              </g>
            )
          })}
        </g>

        {[...graph.nodes]
          .sort((a, c) => Number(a.kind === 'destination') - Number(c.kind === 'destination'))
          .map((node) => {
            const selected = selection?.kind === 'node' && selection.id === node.id
            const dim = !touches(node.vantages) || (matches !== null && !matches.has(node.id))
            return (
              <g
                key={node.id}
                className={`${styles.node} ${dim ? styles.dim : ''}`}
                transform={`translate(${node.x} ${node.y})`}
                role="button"
                tabIndex={0}
                aria-pressed={selected}
                aria-label={nodeAria(node)}
                data-overlay-node={node.id}
                onClick={() => onSelect({ kind: 'node', id: node.id })}
                onDoubleClick={() => {
                  if (node.kind !== 'group') return
                  if (node.end) onExpand(`end:${node.end}`)
                  else if (node.networkKey) onExpand(node.networkKey)
                }}
                onKeyDown={(e) => keyDown(node, e)}
                onMouseEnter={() => setHover({ kind: 'node', id: node.id })}
                onMouseLeave={() =>
                  setHover((h) => (h?.kind === 'node' && h.id === node.id ? null : h))
                }
                onFocus={(e) => {
                  setHover({ kind: 'node', id: node.id })
                  // Not every browser scrolls to a part of a drawing that gets the focus.
                  e.currentTarget.scrollIntoView?.({ block: 'nearest', inline: 'nearest' })
                }}
                onBlur={() => setHover((h) => (h?.kind === 'node' && h.id === node.id ? null : h))}
              >
                {node.kind === 'source' ? (
                  <>
                    {/* Hit areas: every node is a 24px+ target (WCAG 2.5.8). */}
                    <rect
                      className={styles.hit}
                      x={narrow ? -14 : -(Math.min(104, node.label.length * 7) + 22)}
                      y={-14}
                      width={narrow ? 28 : Math.min(104, node.label.length * 7) + 36}
                      height={28}
                      rx={6}
                    />
                    <rect className={styles.source} x={-7} y={-7} width={14} height={14} rx={3} />
                    <text
                      className={styles.label}
                      x={narrow ? -10 : -14}
                      y={narrow ? -16 : 4}
                      textAnchor={narrow ? 'start' : 'end'}
                    >
                      {clip(node.label, 104)}
                    </text>
                    {node.sharedBy && !narrow ? (
                      <text className={styles.labelMuted} x={-14} y={17} textAnchor="end">
                        {clip(node.sharedBy, 104)}
                      </text>
                    ) : null}
                  </>
                ) : node.kind === 'destination' ? (
                  <>
                    <rect
                      className={styles.hit}
                      x={-14}
                      y={-14}
                      width={
                        narrow
                          ? 28
                          : 30 +
                            Math.min(128, Math.max(node.label.length, (node.ip ?? '').length) * 7)
                      }
                      height={34}
                      rx={6}
                    />
                    <circle className={styles.destinationOuter} r={10} />
                    {/* The centre takes the target network's colour, so every
                      network in the legend is visible on the graph. */}
                    <circle
                      className={node.networkKey ? slotClass(node) : styles.destinationInner}
                      r={4.5}
                    />
                    <text
                      className={styles.label}
                      x={narrow ? 12 : 16}
                      y={narrow ? -18 : 0}
                      textAnchor={narrow ? 'end' : undefined}
                    >
                      {clip(node.label, 128)}
                    </text>
                    {node.ip && node.ip !== node.label ? (
                      <text
                        className={styles.labelMuted}
                        x={narrow ? 12 : 16}
                        y={narrow ? 26 : 13}
                        textAnchor={narrow ? 'end' : undefined}
                      >
                        {node.ip}
                      </text>
                    ) : null}
                  </>
                ) : node.kind === 'group' ? (
                  <>
                    <rect className={styles.hit} x={-18} y={-14} width={36} height={28} rx={8} />
                    <rect
                      className={`${styles.hop} ${slotClass(node)}`}
                      x={-15}
                      y={-9}
                      width={30}
                      height={18}
                      rx={9}
                    />
                    {troubled(node) ? (
                      <rect
                        className={styles.deviceRing}
                        x={-20}
                        y={-14}
                        width={40}
                        height={28}
                        rx={14}
                      />
                    ) : null}
                    <text
                      className={`${styles.groupText} ${node.networkKey ? '' : styles.groupTextPlain}`}
                      x={0}
                      y={3.5}
                      textAnchor="middle"
                    >
                      {node.members?.length ?? 0}
                    </text>
                    <text className={styles.labelMuted} x={0} y={24} textAnchor="middle">
                      {clip(
                        node.end
                          ? node.end === 'near'
                            ? 'first hops'
                            : 'last hops'
                          : node.network?.asn
                            ? `AS${node.network.asn}`
                            : networkName(node.network),
                        Math.max(colW - 8, 48),
                      )}
                    </text>
                  </>
                ) : (
                  <>
                    <circle className={styles.hit} r={13} />
                    {mineAt(node) ? (
                      // One of the tenant's own interfaces: a square, so it
                      // reads without colour; an amber ring when its
                      // counters show a problem.
                      <>
                        <rect
                          className={`${styles.hop} ${slotClass(node)}`}
                          x={-HOP_R}
                          y={-HOP_R}
                          width={HOP_R * 2}
                          height={HOP_R * 2}
                          rx={2}
                          data-owned-interface={mineAt(node)?.state}
                        />
                        {troubled(node) ? (
                          // Outside the red loss ring, so a lossy hop that is
                          // also your troubled device shows both.
                          <rect
                            className={styles.deviceRing}
                            x={-15}
                            y={-15}
                            width={30}
                            height={30}
                            rx={5}
                          />
                        ) : null}
                      </>
                    ) : (
                      <circle className={`${styles.hop} ${slotClass(node)}`} r={HOP_R} />
                    )}
                    {(() => {
                      // A selected, lossy or matched hop keeps its whole label
                      // even when the columns are too narrow for the rest.
                      const emphasized =
                        selected || lossy(node) || (matches !== null && matches.has(node.id))
                      if (!showLabels && !emphasized) return null
                      return (
                        <text className={styles.labelMuted} x={0} y={20} textAnchor="middle">
                          {clip(node.label, emphasized ? Math.max(colW - 8, 150) : colW - 8)}
                        </text>
                      )
                    })()}
                  </>
                )}
                {(node.kind === 'hop' || node.kind === 'group') && node.mpls ? (
                  <g className={styles.mplsBadge}>
                    <rect x={-18} y={-16} width={12} height={11} rx={2} />
                    <text x={-12} y={-7.5} textAnchor="middle">
                      M
                    </text>
                  </g>
                ) : null}
                {node.kind !== 'source' && lossy(node) ? (
                  <>
                    <circle className={styles.lossRing} r={node.kind === 'destination' ? 13 : 11} />
                    <circle className={styles.lossBadge} cx={10} cy={-10} r={6} />
                    <text className={styles.lossGlyph} x={10} y={-7} textAnchor="middle">
                      !
                    </text>
                  </>
                ) : null}
                {selected ? (
                  <circle
                    className={styles.selectedRing}
                    r={(node.kind === 'group' ? 20 : 15) + (troubled(node) ? 4 : 0)}
                  />
                ) : null}
              </g>
            )
          })}
      </svg>

      {hovered && hovered.kind !== 'source'
        ? inLayer(
            <div
              className={styles.tooltip}
              style={place(hovered.x + 6, hovered.y)}
              role="presentation"
            >
              <span className={styles.tooltipTitle}>
                {hovered.kind === 'group'
                  ? `${networkName(hovered.network)} · ${hovered.label}`
                  : (hovered.hostname ?? hovered.ip ?? hovered.label)}
              </span>
              <dl className={styles.facts}>
                {hovered.ip && hovered.hostname ? (
                  <>
                    <dt>Address</dt>
                    <dd className={styles.mono}>{hovered.ip}</dd>
                  </>
                ) : null}
                {hovered.kind !== 'group' ? (
                  <>
                    <dt>Network</dt>
                    <dd>
                      {hovered.network ? networkName(hovered.network) : unnamedNetwork(hovered.ip)}
                    </dd>
                  </>
                ) : null}
                {hovered.network?.prefix ? (
                  <>
                    <dt>Prefix</dt>
                    <dd className={styles.mono}>{hovered.network.prefix}</dd>
                  </>
                ) : null}
                {hovered.measures.find((m) => m.node.geo)?.node.geo ? (
                  <>
                    <dt>Location</dt>
                    <dd>
                      {[
                        hovered.measures.find((m) => m.node.geo)?.node.geo?.city,
                        hovered.measures.find((m) => m.node.geo)?.node.geo?.country,
                      ]
                        .filter(Boolean)
                        .join(', ')}
                    </dd>
                  </>
                ) : hovered.network?.country ? (
                  <>
                    <dt>Registered in</dt>
                    <dd>{hovered.network.country}</dd>
                  </>
                ) : null}
                <dt>Response</dt>
                <dd>
                  {(() => {
                    const best = hovered.measures.reduce<number | undefined>((m, x) => {
                      const r = rttOf(x.node, metric)
                      return x.node.received > 0 && (m === undefined || r < m) ? r : m
                    }, undefined)
                    return best === undefined ? '—' : `${ms(best)} (${metric})`
                  })()}
                </dd>
                {hovered.mpls ? (
                  <>
                    <dt>MPLS</dt>
                    <dd className={styles.mono}>
                      {Array.from(
                        new Set(
                          hovered.measures.flatMap((m) => (m.node.mpls ?? []).map((l) => l.label)),
                        ),
                      ).join(', ')}
                    </dd>
                  </>
                ) : null}
                <dt>Answered</dt>
                <dd>
                  {hovered.received} of {hovered.sent} probes
                </dd>
                {hovered.sent > 0 ? (
                  <>
                    <dt>{lossOf(hovered).kind === 'forwarding' ? 'Forwarding loss' : 'Loss'}</dt>
                    <dd>{pct(lossOf(hovered).ratio)}</dd>
                  </>
                ) : null}
                {mineAt(hovered) ? (
                  <>
                    <dt>Your device</dt>
                    <dd className={mineAt(hovered)?.name ? undefined : styles.mono}>
                      {deviceName(mineAt(hovered) as OwnedInterface)}
                    </dd>
                    <dt>Interface health</dt>
                    <dd>{mineAt(hovered)?.summary}</dd>
                  </>
                ) : null}
                <dt>Traced from</dt>
                <dd>{hovered.vantages.map((v) => vantageLabels.get(v) ?? v).join(', ')}</dd>
              </dl>
            </div>,
          )
        : null}
      {hoveredEdge
        ? inLayer(
            <div
              className={styles.tooltip}
              style={place(edgeShape(hoveredEdge).label[0], edgeShape(hoveredEdge).label[1])}
              role="presentation"
            >
              <span className={styles.tooltipTitle}>
                {hoveredEdge.loopBack
                  ? 'Routing loop'
                  : hoveredEdge.kind === 'unreached'
                    ? 'The trace stopped before the target'
                    : hoveredEdge.kind === 'gap'
                      ? hoveredEdge.missingHops === undefined
                        ? 'Hops in between did not answer'
                        : `${hoveredEdge.missingHops} ${hoveredEdge.missingHops === 1 ? 'hop' : 'hops'} in between did not answer`
                      : 'Link'}
              </span>
              <dl className={styles.facts}>
                {hoveredEdge.delayMs !== undefined ? (
                  <>
                    <dt>Adds</dt>
                    <dd>{ms(hoveredEdge.delayMs)}</dd>
                  </>
                ) : null}
                {hoveredEdge.mplsTunnel ? (
                  <>
                    <dt>MPLS</dt>
                    <dd>Inferred tunnel: routers hidden inside</dd>
                  </>
                ) : null}
                {hoveredEdge.loopBack ? (
                  <>
                    <dt>Loop</dt>
                    <dd>Leads back to an address the route passed</dd>
                  </>
                ) : null}
                <dt>Traced from</dt>
                <dd>{hoveredEdge.vantages.map((v) => vantageLabels.get(v) ?? v).join(', ')}</dd>
              </dl>
            </div>,
          )
        : null}
    </>
  )
}
