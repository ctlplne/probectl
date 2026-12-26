// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { OverlayGraph, OverlayNode } from './pathOverlay'

/**
 * layoutOverlay places a merged path graph left to right: every vantage in
 * the first column, every target in the last, and each hop in the column of
 * the longest route that reaches it. Edges that skip columns get virtual
 * bends so they can be ordered and routed like the rest, and a few
 * barycenter sweeps reduce crossings. Columns have a fixed width chosen by
 * the caller, so text never scales: zooming changes the spacing.
 */

export interface OverlayGeometry {
  colW: number
  rowH: number
  left: number
  right: number
  top: number
  bottom: number
}

export interface OverlaySize {
  width: number
  height: number
  layers: number
  maxRows: number
}

interface Unit {
  from: string
  to: string
}

const SWEEPS = 6
/** Above this many segments between two columns, crossings are not counted
 * (the sweeps still run): the count is quadratic and only picks the best. */
const MAX_COUNTED_SEGMENTS = 400

function breakCycles(graph: OverlayGraph, out: Map<string, string[]>): Set<string> {
  // An address seen at two distances (a routing loop, or two vantages
  // disagreeing) can close a cycle. Reversing each back edge found by a
  // depth-first walk from the vantages makes the graph acyclic for layering.
  const reversed = new Set<string>()
  const state = new Map<string, 1 | 2>()
  const edgeIDs = new Map<string, string>()
  for (const e of graph.edges) edgeIDs.set(`${e.from}\u0000${e.to}`, e.id)
  const roots = [
    ...graph.nodes.filter((n) => n.kind === 'source'),
    ...graph.nodes.filter((n) => n.kind !== 'source'),
  ]
  for (const root of roots) {
    if (state.has(root.id)) continue
    const stack: Array<{ id: string; next: number }> = [{ id: root.id, next: 0 }]
    state.set(root.id, 1)
    while (stack.length > 0) {
      const top = stack[stack.length - 1]
      const succ = out.get(top.id) ?? []
      if (top.next >= succ.length) {
        state.set(top.id, 2)
        stack.pop()
        continue
      }
      const to = succ[top.next++]
      const seen = state.get(to)
      if (seen === 1) {
        const id = edgeIDs.get(`${top.id}\u0000${to}`)
        if (id) reversed.add(id)
      } else if (seen === undefined) {
        state.set(to, 1)
        stack.push({ id: to, next: 0 })
      }
    }
  }
  return reversed
}

function assignLayers(graph: OverlayGraph, reversed: Set<string>, byID: Map<string, OverlayNode>) {
  const preds = new Map<string, string[]>()
  const succs = new Map<string, string[]>()
  for (const n of graph.nodes) {
    preds.set(n.id, [])
    succs.set(n.id, [])
  }
  for (const e of graph.edges) {
    const [a, c] = reversed.has(e.id) ? [e.to, e.from] : [e.from, e.to]
    if (!byID.has(a) || !byID.has(c) || a === c) continue
    preds.get(c)?.push(a)
    succs.get(a)?.push(c)
  }
  const indegree = new Map<string, number>()
  for (const n of graph.nodes) indegree.set(n.id, preds.get(n.id)?.length ?? 0)
  const queue = graph.nodes.filter((n) => indegree.get(n.id) === 0).map((n) => n.id)
  for (const n of graph.nodes) n.layer = 0
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i]
    const node = byID.get(id) as OverlayNode
    for (const next of succs.get(id) ?? []) {
      const target = byID.get(next) as OverlayNode
      target.layer = Math.max(target.layer, node.layer + 1)
      const left = (indegree.get(next) ?? 0) - 1
      indegree.set(next, left)
      if (left === 0) queue.push(next)
    }
  }
  // Targets close every route, so they share the last column.
  let lastHop = 0
  for (const n of graph.nodes) if (n.kind !== 'destination') lastHop = Math.max(lastHop, n.layer)
  for (const n of graph.nodes)
    if (n.kind === 'destination') n.layer = Math.max(n.layer, lastHop + 1)
}

/** Splits every edge into one-column segments through virtual bend ids. */
function unitSegments(graph: OverlayGraph, reversed: Set<string>, byID: Map<string, OverlayNode>) {
  const virtualLayer = new Map<string, number>()
  const chains = new Map<string, string[]>()
  const units: Unit[] = []
  for (const e of graph.edges) {
    const a = byID.get(reversed.has(e.id) ? e.to : e.from)
    const c = byID.get(reversed.has(e.id) ? e.from : e.to)
    if (!a || !c || a === c) continue
    const chain = [a.id]
    for (let layer = a.layer + 1; layer < c.layer; layer++) {
      const id = `v:${e.id}:${layer}`
      virtualLayer.set(id, layer)
      chain.push(id)
    }
    chain.push(c.id)
    for (let i = 0; i + 1 < chain.length; i++) units.push({ from: chain[i], to: chain[i + 1] })
    chains.set(e.id, chain)
  }
  return { virtualLayer, chains, units }
}

function crossings(
  columns: string[][],
  units: Unit[],
  pos: Map<string, number>,
  layerOf: (id: string) => number,
) {
  let total = 0
  const byLayer = new Map<number, Unit[]>()
  for (const u of units) {
    const l = layerOf(u.from)
    byLayer.set(l, [...(byLayer.get(l) ?? []), u])
  }
  for (let l = 0; l + 1 < columns.length; l++) {
    const segs = byLayer.get(l) ?? []
    if (segs.length > MAX_COUNTED_SEGMENTS) continue
    for (let i = 0; i < segs.length; i++) {
      for (let j = i + 1; j < segs.length; j++) {
        const da = (pos.get(segs[i].from) ?? 0) - (pos.get(segs[j].from) ?? 0)
        const db = (pos.get(segs[i].to) ?? 0) - (pos.get(segs[j].to) ?? 0)
        if (da * db < 0) total++
      }
    }
  }
  return total
}

function sweep(
  columns: string[][],
  neighbours: Map<string, string[]>,
  pos: Map<string, number>,
  order: number[],
) {
  for (const l of order) {
    const column = columns[l]
    const keyed = column.map((id, i) => {
      const ns = neighbours.get(id) ?? []
      const key =
        ns.length > 0
          ? ns.reduce((s, n) => s + (pos.get(n) ?? 0), 0) / ns.length
          : (pos.get(id) ?? i)
      return { id, key, i }
    })
    keyed.sort((a, c) => a.key - c.key || a.i - c.i)
    columns[l] = keyed.map((k) => k.id)
    columns[l].forEach((id, i) => pos.set(id, i))
  }
}

export function layoutOverlay(graph: OverlayGraph, geo: OverlayGeometry): OverlaySize {
  const byID = new Map(graph.nodes.map((n) => [n.id, n]))
  const out = new Map<string, string[]>()
  for (const e of graph.edges) out.set(e.from, [...(out.get(e.from) ?? []), e.to])
  const reversed = breakCycles(graph, out)
  assignLayers(graph, reversed, byID)
  const { virtualLayer, chains, units } = unitSegments(graph, reversed, byID)
  const layerOf = (id: string) => byID.get(id)?.layer ?? virtualLayer.get(id) ?? 0

  const layers = graph.nodes.reduce((m, n) => Math.max(m, n.layer), 0) + 1
  const columns: string[][] = Array.from({ length: layers }, () => [])
  // Initial order: vantages as given, then by first discovery from them.
  const seeded = new Set<string>()
  const visit = (id: string) => {
    if (seeded.has(id)) return
    seeded.add(id)
    columns[layerOf(id)].push(id)
  }
  const down = new Map<string, string[]>()
  const up = new Map<string, string[]>()
  for (const u of units) {
    down.set(u.from, [...(down.get(u.from) ?? []), u.to])
    up.set(u.to, [...(up.get(u.to) ?? []), u.from])
  }
  const queue = graph.nodes.filter((n) => n.kind === 'source').map((n) => n.id)
  for (let i = 0; i < queue.length; i++) {
    visit(queue[i])
    for (const next of down.get(queue[i]) ?? []) if (!seeded.has(next)) queue.push(next)
  }
  for (const n of graph.nodes) visit(n.id)
  for (const id of virtualLayer.keys()) visit(id)

  const pos = new Map<string, number>()
  columns.forEach((column) => column.forEach((id, i) => pos.set(id, i)))
  let best = columns.map((c) => [...c])
  let bestCrossings = crossings(columns, units, pos, layerOf)
  const downOrder = Array.from({ length: layers - 1 }, (_, i) => i + 1)
  const upOrder = Array.from({ length: layers - 1 }, (_, i) => layers - 2 - i)
  for (let s = 0; s < SWEEPS && bestCrossings > 0; s++) {
    sweep(columns, up, pos, downOrder)
    sweep(columns, down, pos, upOrder)
    const c = crossings(columns, units, pos, layerOf)
    if (c < bestCrossings) {
      bestCrossings = c
      best = columns.map((col) => [...col])
    }
  }

  const maxRows = Math.max(1, ...best.map((c) => c.length))
  const xy = new Map<string, [number, number]>()
  best.forEach((column, layer) => {
    const offset = (maxRows - column.length) / 2
    column.forEach((id, i) => {
      const x = geo.left + layer * geo.colW
      const y = geo.top + (i + offset) * geo.rowH + geo.rowH / 2
      xy.set(id, [x, y])
      const node = byID.get(id)
      if (node) {
        node.order = i
        node.x = x
        node.y = y
      }
    })
  })
  for (const e of graph.edges) {
    const chain = chains.get(e.id)
    if (!chain) {
      e.points = []
      continue
    }
    const points = chain.map((id): [number, number] => xy.get(id) ?? [0, 0])
    e.points = reversed.has(e.id) ? points.reverse() : points
  }
  return {
    width: geo.left + (layers - 1) * geo.colW + geo.right,
    height: geo.top + maxRows * geo.rowH + geo.bottom,
    layers,
    maxRows,
  }
}

/** Column width that fits `layers` columns in `available` pixels, within the
 * readable bounds; the caller scales it to zoom. */
export function fitColumnWidth(
  layers: number,
  available: number,
  left: number,
  right: number,
  least = 44,
) {
  if (layers <= 1) return 140
  return Math.max(least, Math.min(140, (available - left - right) / (layers - 1)))
}
