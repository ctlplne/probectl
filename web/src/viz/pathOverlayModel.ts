// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// What the path view draws, as plain functions of the overlay rounds: the
// page calls them for the screen, and the snapshot calls them for the file,
// so a downloaded view says exactly what the screen said.

import type { PathOverlayItem } from '../api/paths'
import { formatPercentValue, formatUnit } from '../i18n/number'
import {
  assignNetworks,
  buildOverlay,
  networkName,
  type DelayMetric,
  type OverlayGraph,
  type OverlayNetwork,
  type OverlayNode,
  type OverlaySource,
} from './pathOverlay'
import { fitColumnWidth, layoutOverlay, type OverlaySize } from './pathOverlayLayout'
import { ZOOM_STEPS, type PathGraphOptions } from './pathViewOptions'

export const GEOMETRY = { rowH: 68, top: 44, bottom: 30 }
/** Below this column width the graph leaves hop addresses off its nodes. */
export const LABEL_MIN_COLUMN = 96

/** Below this width, that of a phone, the names of the two ends stand above them and not beside them: they took
 * more than half of the drawing, and its far end was cut off. */
const NARROW = 480
const NARROW_MARGINS = { left: 22, right: 22 }

/** Room for the vantage names on the left and the target's label on the
 * right, sized to the labels themselves (approximate caption widths). */
export function marginsFor(graph: OverlayGraph) {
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

export function toSources(items: readonly PathOverlayItem[]): OverlaySource[] {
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
export function directionLabel(item: PathOverlayItem) {
  return `${item.agent_name ?? item.label} → ${item.peer_agent_name ?? item.peer_agent_id ?? 'peer'}`
}

/** How each vantage is named in words: "Agent edge-a", or the round's label. */
export function vantageLabelsOf(items: readonly PathOverlayItem[]): Map<string, string> {
  return new Map(items.map((i) => [i.vantage, i.agent_name ? `Agent ${i.agent_name}` : i.label]))
}

/** A node as the findings name it: a network for a group, else its name or address. */
export function nodeName(n?: OverlayNode) {
  return n ? (n.kind === 'group' ? networkName(n.network) : (n.hostname ?? n.ip ?? n.label)) : ''
}

/** Colour slots from every vantage, so filtering never repaints a network. */
export function networkSlots(
  items: readonly PathOverlayItem[],
  metric: DelayMetric,
): OverlayNetwork[] {
  if (items.length === 0) return []
  const all = buildOverlay(toSources(items), { metric, groupNetworks: false })
  layoutOverlay(all, { colW: 80, ...GEOMETRY, ...marginsFor(all) })
  return assignNetworks(all.nodes)
}

export type OverlayLayoutOptions = Pick<
  PathGraphOptions,
  'metric' | 'group' | 'collapseNear' | 'collapseFar' | 'vantages' | 'zoom'
>

/** The graph for the rounds shown, laid out to fit `width` at the chosen zoom. */
export function overlayLayout(
  shown: readonly PathOverlayItem[],
  options: OverlayLayoutOptions,
  expanded: ReadonlySet<string>,
  width: number,
  keepIP?: string,
): { graph: OverlayGraph; size: OverlaySize; colW: number; narrow: boolean } {
  const graph = buildOverlay(toSources(shown), {
    metric: options.metric,
    groupNetworks: options.group,
    expanded,
    keepIP,
    collapseNear: options.collapseNear,
    collapseFar: options.collapseFar,
    groupVantages: options.vantages === 'each' ? undefined : options.vantages,
  })
  const narrow = width < NARROW
  const margins = narrow ? NARROW_MARGINS : marginsFor(graph)
  const probe = layoutOverlay(graph, { colW: 80, ...GEOMETRY, ...margins })
  const fit = fitColumnWidth(
    probe.layers,
    width,
    margins.left,
    margins.right,
    narrow ? 24 : undefined,
  )
  const colW = fit * ZOOM_STEPS[options.zoom]
  const size = layoutOverlay(graph, { colW, ...GEOMETRY, ...margins })
  return { graph, size, colW, narrow }
}

/** The view's number formats: milliseconds, percent, kilometres. */
export function measureFormat(locale: string) {
  return {
    ms: (v: number) => formatUnit(v, 'ms', locale, { maximumFractionDigits: v < 10 ? 1 : 0 }),
    pct: (r: number) => formatPercentValue(r * 100, locale, { maximumFractionDigits: 0 }),
    km: (v: number) => formatUnit(v, 'km', locale, { maximumFractionDigits: 0 }),
  }
}
