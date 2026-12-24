// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { TopoEdge, TopoNode } from '../api/topology'

/**
 * Layered layout for the S43 topology graph: nodes group into columns by kind
 * (the natural dependency order — agents probe through hops/devices to hosts;
 * services overlay; routing anchors the right edge), stack alphabetically
 * within a column, and edges connect computed centers. O(nodes + edges), so
 * dense graphs stay fast; legibility on dense graphs is bounded by MAX_NODES
 * with an honest "showing N of M" rather than an unreadable hairball (the PR2+
 * polish iterates layout quality — this is the functional PR1 view).
 */

export const T_NODE_W = 148
export const T_NODE_H = 40
// Keep a useful hop → device → service chain readable as one laptop overview.
// Edges still get a dedicated channel; edgePath bounds its curve to this gap.
export const T_COL_GAP = 48
export const T_ROW_GAP = 14
export const T_MARGIN = 30
/** Vertical room above the node grid for the per-kind column headers. */
export const T_HEADER = 30

/** Render cap for dense graphs, aligned with the path graph's interactive-node bound. */
export const MAX_NODES = 120

const KIND_ORDER = [
  'agent',
  'hop',
  'device',
  'host',
  'service',
  'kubernetes_service',
  'kubernetes_pod',
  'kubernetes_workload',
  'as',
  'prefix',
  'cloud_network',
  'cloud_subnet',
  'cloud_gateway',
  'cloud_peering',
]

// A curve reaches three quarters of its bow: 38 stays inside the margin of the last column.
const T_EDGE_BOW = 38

/** A gentle S-curve between columns. Within one column a link goes out on the right and comes
 * back, clear of the boxes between, and the further it leads the further out it goes. */
export function edgePath({ x1, y1, x2, y2 }: Pick<PlacedEdge, 'x1' | 'y1' | 'x2' | 'y2'>): string {
  if (x1 === x2) {
    const out = x1 + Math.min(T_EDGE_BOW, 20 + Math.abs(y2 - y1) / 6)
    return `M ${x1} ${y1} C ${out} ${y1}, ${out} ${y2}, ${x2} ${y2}`
  }
  const bow = Math.sign(x2 - x1) * Math.min(T_EDGE_BOW, Math.abs(x2 - x1) / 2)
  return `M ${x1} ${y1} C ${x1 + bow} ${y1}, ${x2 - bow} ${y2}, ${x2} ${y2}`
}

export interface PlacedNode extends TopoNode {
  x: number
  y: number
}

export interface PlacedEdge extends TopoEdge {
  id: string
  x1: number
  y1: number
  x2: number
  y2: number
}

export interface TopoColumn {
  kind: string
  x: number
}

export interface TopoLayout {
  nodes: PlacedNode[]
  edges: PlacedEdge[]
  /** Populated kind columns, in layout order — drives band headers + legend. */
  columns: TopoColumn[]
  width: number
  height: number
  total: number // total nodes before the render cap
  truncated: boolean
}

export function layoutTopology(nodes: TopoNode[], edges: TopoEdge[]): TopoLayout {
  const total = nodes.length
  const sorted = [...nodes].sort((a, b) => a.label.localeCompare(b.label))
  const capped = sorted.slice(0, MAX_NODES)
  if (capped.length === 0) {
    return {
      nodes: [],
      edges: [],
      columns: [],
      width: T_MARGIN * 2 + T_NODE_W,
      height: T_MARGIN * 2 + T_NODE_H,
      total,
      truncated: false,
    }
  }
  const keep = new Set(capped.map((n) => n.id))

  const columns = KIND_ORDER.map((kind) => ({ kind, nodes: [] as PlacedNode[] }))
  const overflow: PlacedNode[] = []
  for (const n of capped) {
    const kind =
      n.kubernetes && n.kind !== 'kubernetes_pod' && n.kind !== 'kubernetes_service'
        ? 'kubernetes_workload'
        : n.kind
    const col = KIND_ORDER.indexOf(kind)
    const placed: PlacedNode = { ...n, x: 0, y: 0 }
    if (col >= 0) columns[col].nodes.push(placed)
    else overflow.push(placed)
  }
  if (overflow.length) columns.push({ kind: 'other', nodes: overflow })

  const populated = columns.filter((c) => c.nodes.length > 0)
  const maxRows = Math.max(1, ...populated.map((c) => c.nodes.length))
  const height = T_HEADER + T_MARGIN * 2 + maxRows * T_NODE_H + (maxRows - 1) * T_ROW_GAP
  const width = T_MARGIN * 2 + populated.length * T_NODE_W + (populated.length - 1) * T_COL_GAP

  const byID = new Map<string, PlacedNode>()
  const placedColumns: TopoColumn[] = []
  populated.forEach(({ kind, nodes: col }, ci) => {
    const colHeight = col.length * T_NODE_H + (col.length - 1) * T_ROW_GAP
    const top = T_HEADER + (height - T_HEADER - colHeight) / 2
    const x = T_MARGIN + ci * (T_NODE_W + T_COL_GAP)
    placedColumns.push({ kind, x })
    col.forEach((n, ri) => {
      n.x = x
      n.y = top + ri * (T_NODE_H + T_ROW_GAP)
      byID.set(n.id, n)
    })
  })

  const placedEdges: PlacedEdge[] = []
  for (const e of edges) {
    if (!keep.has(e.from) || !keep.has(e.to)) continue
    const a = byID.get(e.from)
    const b = byID.get(e.to)
    if (!a || !b) continue
    // A link leaves the side that faces the other box. Within a column both ends are on the right.
    placedEdges.push({
      ...e,
      id: `${e.from}|${e.kind}|${e.to}`,
      x1: b.x < a.x ? a.x : a.x + T_NODE_W,
      y1: a.y + T_NODE_H / 2,
      x2: b.x > a.x ? b.x : b.x + T_NODE_W,
      y2: b.y + T_NODE_H / 2,
    })
  }

  return {
    nodes: [...byID.values()],
    edges: placedEdges,
    columns: placedColumns,
    width,
    height,
    total,
    truncated: total > capped.length,
  }
}
