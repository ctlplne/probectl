// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { HopNetwork, HopNode, Path, PathOverlayItem } from '../api/paths'
import { summarizePathForGraph } from './layout'

/**
 * pathOverlay merges the paths several vantages traced to one target into a
 * single graph: the control plane and every agent on the left, the target on
 * the right, and every hop they share drawn once. It is the model behind the
 * path view; layoutOverlay positions it. Everything here is pure, so the
 * merge, the gaps and the delay estimates are unit-tested apart from the SVG.
 */

export type DelayMetric = 'min' | 'avg' | 'max'

/** One vantage's round, as the overlay API serves it. */
export interface OverlaySource {
  vantage: string
  label: string
  path: Path
  observedAt?: string
}

/** What one vantage measured at one responder. */
export interface VantageMeasure {
  vantage: string
  ttl: number
  node: HopNode
}

export type OverlayNodeKind = 'source' | 'hop' | 'destination' | 'group'

export interface OverlayNode {
  id: string
  kind: OverlayNodeKind
  ip?: string
  /** Short on-graph label: the hostname's first labels, else the address. */
  label: string
  vantages: string[]
  measures: VantageMeasure[]
  sent: number
  received: number
  /** The engine's own response loss, weighted by probes sent per vantage. */
  responseLoss: number
  /** Loss that carries on toward the target; undefined on older rounds. */
  forwardingLoss?: number
  network?: HopNetwork
  networkKey?: string
  hostname?: string
  mpls: boolean
  /** A group node stands for these collapsed hop nodes. */
  members?: OverlayNode[]
  /** Routes that visit this address twice: a routing loop. */
  loops?: { vantage: string; ttls: number[] }[]
  /** A group of the hops collapsed at the start (near the vantages) or the
   * end (near the target) of the route. */
  end?: 'near' | 'far'
  /** For a group of vantages: what they share ("AS64501 EDGE-ISP"). */
  sharedBy?: string
  layer: number
  order: number
  x: number
  y: number
}

/** link: observed adjacency. gap: hops that never answered sit between the
 * two ends (missingHops of them, undefined when unknown). unreached: the
 * vantage's trace stopped before the target. */
export type OverlayEdgeKind = 'link' | 'gap' | 'unreached'

export interface OverlayEdge {
  id: string
  from: string
  to: string
  kind: OverlayEdgeKind
  vantages: string[]
  missingHops?: number
  /** Estimated delay this edge adds (ms), from the vantage that reaches its
   * far end fastest: that vantage's far-end response minus its near-end one. */
  delayMs?: number
  /** The engine inferred hidden MPLS routers inside this link: the quoted
   * TTL the far end returned rose by one over the near end's. */
  mplsTunnel?: { fromQuotedTTL: number; toQuotedTTL: number }
  /** This link leads back to an address its route already passed. */
  loopBack?: boolean
  /** Routed polyline, set by layoutOverlay. */
  points: Array<[number, number]>
}

export interface OverlayNetwork {
  key: string
  asn?: number
  name: string
  /** 1..4 is the network's colour slot in fixed order; 0 means "Other". */
  slot: number
}

export interface OverlayGraph {
  nodes: OverlayNode[]
  edges: OverlayEdge[]
  networks: OverlayNetwork[]
  /** Responders across every vantage, and how many the graph shows. */
  totalResponders: number
  shownResponders: number
}

export interface OverlayOptions {
  metric: DelayMetric
  /** Collapse each run of hops inside one network into one node. */
  groupNetworks: boolean
  /** Network keys the reader expanded while grouping is on. */
  expanded?: ReadonlySet<string>
  /** A responder the reader selected stays on a summarized graph. */
  keepIP?: string
  /** Collapse this many hops after each vantage, and before the target. */
  collapseNear?: number
  collapseFar?: number
  /** Draw vantages that start in the same network, or country, as one. */
  groupVantages?: VantageGrouping
}

export type VantageGrouping = 'network' | 'country'

/** The loss a node's state is judged by: forwarding loss, or for rounds
 * stored before it was computed, the share of probes it did not answer. */
export function lossOf(node: OverlayNode): { ratio: number; kind: 'forwarding' | 'response' } {
  if (node.forwardingLoss !== undefined) return { ratio: node.forwardingLoss, kind: 'forwarding' }
  return { ratio: node.responseLoss, kind: 'response' }
}

export const NETWORK_SLOTS = 4

export function sourceID(vantage: string) {
  return `src:${vantage}`
}

export function networkKeyOf(network?: HopNetwork): string | undefined {
  if (!network) return undefined
  if (network.asn) return `AS${network.asn}`
  return network.name || network.ixp || undefined
}

/** The organisation part of a registry AS name. Team Cymru serves
 * "HANDLE - Organisation, CC"; a plain name (an ASN file's organisation
 * column) passes through. A name that only repeats the AS number is dropped. */
export function organisationName(raw: string | undefined, asn?: number): string {
  let name = (raw ?? '').trim()
  const dash = name.indexOf(' - ')
  if (dash > 0) name = name.slice(dash + 3).trim()
  name = name.replace(/,\s*[A-Z]{2}$/, '').replace(/[,\s]+$/, '')
  if (asn && name.toUpperCase() === `AS${asn}`) return ''
  return name
}

export function networkName(network?: HopNetwork): string {
  if (!network) return 'Unknown network'
  const name = organisationName(network.name, network.asn) || network.ixp || ''
  if (network.asn) return name ? `AS${network.asn} ${name}` : `AS${network.asn}`
  return name || 'Unknown network'
}

export function rttOf(node: HopNode, metric: DelayMetric): number {
  return metric === 'min' ? node.rtt_min_ms : metric === 'max' ? node.rtt_max_ms : node.rtt_avg_ms
}

function hopID(ip: string, targetIP: string) {
  return ip === targetIP ? `dst:${ip}` : `ip:${ip}`
}

interface Builder {
  nodes: Map<string, OverlayNode>
  edges: Map<string, OverlayEdge>
  fwd: Map<string, { lost: number; sent: number }>
}

function ensureNode(b: Builder, id: string, kind: OverlayNodeKind, label: string, ip?: string) {
  let node = b.nodes.get(id)
  if (!node) {
    node = {
      id,
      kind,
      ip,
      label,
      vantages: [],
      measures: [],
      sent: 0,
      received: 0,
      responseLoss: 0,
      mpls: false,
      layer: 0,
      order: 0,
      x: 0,
      y: 0,
    }
    b.nodes.set(id, node)
  }
  return node
}

function addVantage(list: string[], vantage: string) {
  if (!list.includes(vantage)) list.push(vantage)
}

function addEdge(
  b: Builder,
  from: string,
  to: string,
  kind: OverlayEdgeKind,
  vantage: string,
  missingHops?: number,
) {
  if (from === to) return // one router answering at two distances in a row
  const id = `${from}->${to}:${kind}`
  const existing = b.edges.get(id)
  if (existing) {
    addVantage(existing.vantages, vantage)
    if (existing.missingHops !== missingHops) existing.missingHops = undefined
    return
  }
  b.edges.set(id, { id, from, to, kind, vantages: [vantage], missingHops, points: [] })
}

function measureNode(b: Builder, source: OverlaySource, ttl: number, hop: HopNode) {
  const id = hopID(hop.ip, source.path.target_ip)
  const isDestination = id.startsWith('dst:')
  // On the graph a hop is labelled by its address: short, unique and always
  // there. Its hostname (often an interface name first) is in the details.
  const label = isDestination ? source.path.target || hop.ip : hop.ip
  const node = ensureNode(b, id, isDestination ? 'destination' : 'hop', label, hop.ip)
  addVantage(node.vantages, source.vantage)
  node.measures.push({ vantage: source.vantage, ttl, node: hop })
  node.responseLoss =
    node.sent + hop.sent > 0
      ? (node.responseLoss * node.sent + hop.loss_ratio * hop.sent) / (node.sent + hop.sent)
      : 0
  node.sent += hop.sent
  node.received += hop.received
  node.network = node.network ?? hop.network
  node.networkKey = node.networkKey ?? networkKeyOf(hop.network)
  node.hostname = node.hostname ?? hop.hostname
  node.mpls = node.mpls || Boolean(hop.mpls && hop.mpls.length > 0)
  if (hop.forwarding_loss_ratio !== undefined) {
    const acc = b.fwd.get(id) ?? { lost: 0, sent: 0 }
    acc.lost += hop.forwarding_loss_ratio * hop.sent
    acc.sent += hop.sent
    b.fwd.set(id, acc)
  }
  return id
}

/**
 * Addresses one vantage's route visits twice: a routing loop. An address
 * that answers at two hops counts when another hop sits between them and the
 * observed links lead from the first to the later one (unequal-length
 * equal-cost branches can put one router at two distances without a loop;
 * their links do not join that way). A round stored without links counts
 * only when every hop in between answered from one address. Answering at
 * two adjacent hops is not a loop: a router that answers without
 * decrementing the TTL repeats itself once.
 */
export function routingLoops(path: Path): { ip: string; ttls: number[] }[] {
  const seen = new Map<string, number[]>()
  const widths = new Map<number, number>()
  for (const hop of path.hops) {
    widths.set(hop.ttl, hop.nodes.length)
    for (const node of hop.nodes) {
      if (node.ip === path.target_ip) continue
      seen.set(node.ip, [...(seen.get(node.ip) ?? []), hop.ttl])
    }
  }
  const next = new Map<string, string[]>()
  for (const link of path.links ?? []) {
    const key = `${link.ttl}:${link.from}`
    next.set(key, [...(next.get(key) ?? []), `${link.ttl + 1}:${link.to}`])
  }
  const reach = (start: string) => {
    const found = new Set([start])
    const queue = [start]
    while (queue.length > 0) {
      for (const to of next.get(queue.shift() as string) ?? []) {
        if (!found.has(to)) {
          found.add(to)
          queue.push(to)
        }
      }
    }
    return found
  }
  const singleFile = (from: number, to: number) => {
    for (let ttl = from; ttl <= to; ttl++) if (widths.get(ttl) !== 1) return false
    return true
  }
  const loops: { ip: string; ttls: number[] }[] = []
  for (const [ip, list] of seen) {
    const ttls = Array.from(new Set(list)).sort((a, c) => a - c)
    if (ttls.length < 2) continue
    const first = ttls[0]
    const reached = (path.links ?? []).length > 0 ? reach(`${first}:${ip}`) : undefined
    const later = ttls.filter(
      (ttl) => ttl >= first + 2 && (reached ? reached.has(`${ttl}:${ip}`) : singleFile(first, ttl)),
    )
    if (later.length > 0) loops.push({ ip, ttls: [first, ...later] })
  }
  return loops.sort((a, c) => a.ttls[0] - c.ttls[0])
}

const MAX_GAP_FANOUT = 4

/** Adds one vantage's nodes and edges. Hops that never answered become gap
 * edges between the hops around them, so the route stays one line. */
function keepID(path: Path, ip?: string) {
  if (!ip) return undefined
  const hop = path.hops.find((h) => h.nodes.some((n) => n.ip === ip))
  return hop ? `${hop.ttl}:${ip}` : undefined
}

/** Marks the links the engine inferred hidden MPLS routers inside, and the
 * addresses this vantage's route visits twice with the link that returns. */
function markTunnelsAndLoops(b: Builder, source: OverlaySource, path: Path) {
  const linkID = (from: string, to: string) =>
    `${hopID(from, path.target_ip)}->${hopID(to, path.target_ip)}:link`
  for (const inferred of source.path.inferred_mpls ?? []) {
    const edge = b.edges.get(linkID(inferred.from, inferred.to))
    if (edge && !edge.mplsTunnel) {
      edge.mplsTunnel = {
        fromQuotedTTL: inferred.from_quoted_ttl,
        toQuotedTTL: inferred.to_quoted_ttl,
      }
    }
  }
  for (const loop of routingLoops(source.path)) {
    const node = b.nodes.get(hopID(loop.ip, path.target_ip))
    if (!node) continue
    node.loops = [...(node.loops ?? []), { vantage: source.vantage, ttls: loop.ttls }]
    for (const link of path.links) {
      if (link.to !== loop.ip || !loop.ttls.slice(1).includes(link.ttl + 1)) continue
      const edge = b.edges.get(linkID(link.from, link.to))
      if (edge) edge.loopBack = true
    }
  }
}

function addSource(b: Builder, source: OverlaySource, keepIP?: string) {
  const path = summarizePathForGraph(source.path, keepID(source.path, keepIP)).path
  const src = ensureNode(b, sourceID(source.vantage), 'source', source.label)
  addVantage(src.vantages, source.vantage)

  const byTTL = new Map<number, string[]>()
  for (const hop of path.hops) {
    const ids = hop.nodes.map((n) => measureNode(b, source, hop.ttl, n))
    if (ids.length > 0) byTTL.set(hop.ttl, ids)
  }
  const ttls = Array.from(byTTL.keys()).sort((a, c) => a - c)
  const outgoing = new Set<string>()
  const incoming = new Set<string>()
  for (const link of path.links) {
    const from = hopID(link.from, path.target_ip)
    const to = hopID(link.to, path.target_ip)
    if (!b.nodes.has(from) || !b.nodes.has(to)) continue
    addEdge(b, from, to, 'link', source.vantage)
    outgoing.add(`${link.ttl}:${from}`)
    incoming.add(`${link.ttl + 1}:${to}`)
  }
  markTunnelsAndLoops(b, source, path)

  if (ttls.length === 0) {
    const dst = ensureNode(
      b,
      `dst:${path.target_ip}`,
      'destination',
      path.target || path.target_ip,
      path.target_ip,
    )
    addVantage(dst.vantages, source.vantage)
    addEdge(b, src.id, dst.id, 'unreached', source.vantage)
    return
  }

  const first = ttls[0]
  for (const id of byTTL.get(first) ?? []) {
    addEdge(
      b,
      src.id,
      id,
      first === 1 ? 'link' : 'gap',
      source.vantage,
      first === 1 ? undefined : first - 1,
    )
  }
  for (let i = 0; i + 1 < ttls.length; i++) {
    const t = ttls[i]
    const next = ttls[i + 1]
    const near = byTTL.get(t) ?? []
    const far = byTTL.get(next) ?? []
    if (next > t + 1) {
      for (const a of near.slice(0, MAX_GAP_FANOUT)) {
        for (const c of far.slice(0, MAX_GAP_FANOUT))
          addEdge(b, a, c, 'gap', source.vantage, next - t - 1)
      }
      continue
    }
    // Adjacent TTLs where a responder has no observed next hop: the flows
    // through it went unanswered one TTL on. Join it to the next hops that
    // have no observed way in, else to all of them, as an unknown gap.
    const dangling = near.filter((id) => !outgoing.has(`${t}:${id}`) && !id.startsWith('dst:'))
    if (dangling.length === 0) continue
    const orphans = far.filter((id) => !incoming.has(`${next}:${id}`))
    const targets = (orphans.length > 0 ? orphans : far).slice(0, MAX_GAP_FANOUT)
    for (const a of dangling.slice(0, MAX_GAP_FANOUT)) {
      for (const c of targets) addEdge(b, a, c, 'gap', source.vantage, undefined)
    }
  }

  // A responder no edge reaches (its flow's previous hop was silent while the
  // hops before it all link elsewhere) is joined to the previous responding
  // hops as an unknown gap, so it never floats free of the route.
  const reached = new Set<string>()
  for (const edge of b.edges.values())
    if (edge.vantages.includes(source.vantage)) reached.add(edge.to)
  for (let i = 1; i < ttls.length; i++) {
    const previous = byTTL.get(ttls[i - 1]) ?? []
    for (const id of byTTL.get(ttls[i]) ?? []) {
      if (reached.has(id)) continue
      for (const from of previous.slice(0, MAX_GAP_FANOUT))
        addEdge(b, from, id, 'gap', source.vantage, undefined)
      reached.add(id)
    }
  }

  if (!path.destination_reached) {
    const dst = ensureNode(
      b,
      `dst:${path.target_ip}`,
      'destination',
      path.target || path.target_ip,
      path.target_ip,
    )
    addVantage(dst.vantages, source.vantage)
    const last = ttls[ttls.length - 1]
    for (const id of (byTTL.get(last) ?? []).slice(0, MAX_GAP_FANOUT)) {
      addEdge(b, id, dst.id, 'unreached', source.vantage)
    }
  }
}

function measureFor(node: OverlayNode | undefined, vantage: string, metric: DelayMetric) {
  if (!node) return undefined
  if (node.kind === 'source') return 0
  let best: number | undefined
  for (const m of node.measures) {
    if (m.vantage !== vantage || m.node.received === 0) continue
    const r = rttOf(m.node, metric)
    if (r >= 0 && (best === undefined || r < best)) best = r
  }
  return best
}

/** Delay an edge adds: take the vantage that reaches the far end fastest
 * and subtract that same vantage's response at the near end. */
export function edgeDelay(
  edge: OverlayEdge,
  nodes: ReadonlyMap<string, OverlayNode>,
  metric: DelayMetric,
): number | undefined {
  if (edge.kind === 'unreached') return undefined
  const near = nodes.get(edge.from)
  const far = nodes.get(edge.to)
  let bestFar: number | undefined
  let delay: number | undefined
  for (const vantage of edge.vantages) {
    const f = measureFor(far, vantage, metric)
    const n = measureFor(near, vantage, metric)
    if (f === undefined || n === undefined) continue
    if (bestFar === undefined || f < bestFar) {
      bestFar = f
      delay = Math.max(0, f - n)
    }
  }
  return delay
}

function finishNodes(b: Builder) {
  for (const [id, acc] of b.fwd) {
    const node = b.nodes.get(id)
    if (node && acc.sent > 0) node.forwardingLoss = acc.lost / acc.sent
  }
}

/** Collapses each run of hops inside one network into a single node. */
type GroupHead = Pick<OverlayNode, 'id' | 'label' | 'network' | 'networkKey' | 'end' | 'sharedBy'>

/** Replaces each run of two or more nodes that `groupable` keeps, joined by
 * edges whose ends `together` accepts, with one group node, and re-points
 * the edges at it. */
function collapseRuns(
  b: Builder,
  groupable: (n?: OverlayNode) => boolean,
  together: (a: OverlayNode, c: OverlayNode) => boolean,
  head: (members: OverlayNode[], index: number) => GroupHead,
) {
  const parent = new Map<string, string>()
  const find = (id: string): string => {
    let root = id
    while (parent.get(root) && parent.get(root) !== root) root = parent.get(root) as string
    parent.set(id, root)
    return root
  }
  for (const node of b.nodes.values()) if (groupable(node)) parent.set(node.id, node.id)
  for (const edge of b.edges.values()) {
    const a = b.nodes.get(edge.from)
    const c = b.nodes.get(edge.to)
    // A run is grouped whole, silent gaps inside it included.
    if (edge.kind !== 'unreached' && groupable(a) && groupable(c) && together(a!, c!)) {
      parent.set(find(edge.from), find(edge.to))
    }
  }
  const components = new Map<string, OverlayNode[]>()
  for (const id of parent.keys()) {
    const root = find(id)
    components.set(root, [...(components.get(root) ?? []), b.nodes.get(id) as OverlayNode])
  }
  const remap = new Map<string, string>()
  let index = 0
  for (const members of components.values()) {
    if (members.length < 2) continue
    const group = groupNode(head(members, index++), members)
    for (const m of members) {
      remap.set(m.id, group.id)
      b.nodes.delete(m.id)
    }
    b.nodes.set(group.id, group)
  }
  if (remap.size > 0) b.edges = remapEdges(b.edges, remap)
}

function groupNode(head: GroupHead, members: OverlayNode[]): OverlayNode {
  const group: OverlayNode = {
    ...head,
    kind: 'group',
    vantages: [],
    measures: [],
    sent: 0,
    received: 0,
    responseLoss: 0,
    mpls: members.some((m) => m.mpls),
    members,
    ...(members.some((m) => m.loops) ? { loops: members.flatMap((m) => m.loops ?? []) } : {}),
    layer: 0,
    order: 0,
    x: 0,
    y: 0,
  }
  for (const m of members) {
    for (const v of m.vantages) addVantage(group.vantages, v)
    group.measures.push(...m.measures)
    group.responseLoss = Math.max(group.responseLoss, m.responseLoss)
    group.sent += m.sent
    group.received += m.received
    if (m.forwardingLoss !== undefined) {
      group.forwardingLoss = Math.max(group.forwardingLoss ?? 0, m.forwardingLoss)
    }
  }
  return group
}

function remapEdges(edges: Map<string, OverlayEdge>, remap: ReadonlyMap<string, string>) {
  const out = new Map<string, OverlayEdge>()
  for (const edge of edges.values()) {
    const from = remap.get(edge.from) ?? edge.from
    const to = remap.get(edge.to) ?? edge.to
    if (from === to) continue
    const id = `${from}->${to}:${edge.kind}`
    const existing = out.get(id)
    if (existing) {
      for (const v of edge.vantages) addVantage(existing.vantages, v)
      if (existing.missingHops !== edge.missingHops) existing.missingHops = undefined
      existing.mplsTunnel = existing.mplsTunnel ?? edge.mplsTunnel
      existing.loopBack = existing.loopBack || edge.loopBack
    } else {
      out.set(id, { ...edge, id, from, to, vantages: [...edge.vantages] })
    }
  }
  return out
}

/** Collapses each run of hops inside one network into a single node. */
function groupByNetwork(b: Builder, expanded: ReadonlySet<string>) {
  collapseRuns(
    b,
    (n) =>
      n !== undefined &&
      n.kind === 'hop' &&
      n.networkKey !== undefined &&
      !expanded.has(n.networkKey),
    (a, c) => a.networkKey === c.networkKey,
    (members, index) => ({
      id: `grp:${members[0].networkKey}:${index}`,
      label: `${members.length} hops`,
      network: members[0].network,
      networkKey: members[0].networkKey,
    }),
  )
}

/**
 * Collapses the hops within `near` hops of every vantage that reaches them
 * (the start of the route), and the hops within `far` hops of where each
 * vantage's route ends (just before the target), into one node per run.
 * The target, and a responder the reader selected, always stay.
 */
function collapseEnds(b: Builder, near: number, far: number, keepIP?: string) {
  if (near <= 0 && far <= 0) return
  const lastTTL = new Map<string, number>()
  for (const node of b.nodes.values()) {
    for (const m of node.measures)
      lastTTL.set(m.vantage, Math.max(lastTTL.get(m.vantage) ?? 0, m.ttl))
  }
  const side = (n?: OverlayNode): OverlayNode['end'] => {
    if (!n || n.kind !== 'hop' || n.measures.length === 0 || (keepIP && n.ip === keepIP))
      return undefined
    if (near > 0 && n.measures.every((m) => m.ttl <= near)) return 'near'
    if (far > 0 && n.measures.every((m) => (lastTTL.get(m.vantage) ?? 0) - m.ttl < far))
      return 'far'
    return undefined
  }
  collapseRuns(
    b,
    (n) => side(n) !== undefined,
    (a, c) => side(a) === side(c),
    (members, index) => {
      const shared = new Set(members.map((m) => m.networkKey)).size === 1 ? members[0] : undefined
      return {
        id: `end:${side(members[0])}:${index}`,
        label: `${members.length} hops`,
        end: side(members[0]),
        network: shared?.network,
        networkKey: shared?.networkKey,
      }
    },
  )
}

/** Where a vantage's route first reaches a public network: that network,
 * or its country (the registry's, else the located one). */
export function vantageHome(
  path: Path,
  by: VantageGrouping,
): { key: string; name: string } | undefined {
  for (const hop of [...path.hops].sort((a, c) => a.ttl - c.ttl)) {
    for (const node of hop.nodes) {
      if (!node.network?.asn) continue
      if (by === 'network') return { key: `AS${node.network.asn}`, name: networkName(node.network) }
      const country = node.network.country ?? node.geo?.country
      if (country) return { key: country, name: country }
    }
  }
  return undefined
}

/** Replaces the vantages that start in the same place with one source node
 * per place, when two or more share it. */
function groupSources(b: Builder, sources: readonly OverlaySource[], by: VantageGrouping) {
  const byHome = new Map<string, { name: string; ids: string[] }>()
  for (const source of sources) {
    const home = vantageHome(source.path, by)
    if (!home) continue
    const entry = byHome.get(home.key) ?? { name: home.name, ids: [] }
    entry.ids.push(sourceID(source.vantage))
    byHome.set(home.key, entry)
  }
  const remap = new Map<string, string>()
  for (const [key, { name, ids }] of byHome) {
    const members = ids.map((id) => b.nodes.get(id)).filter((n): n is OverlayNode => Boolean(n))
    if (members.length < 2) continue
    const group = groupNode(
      { id: `srcgrp:${key}`, label: `${members.length} vantages`, sharedBy: name },
      members,
    )
    group.kind = 'source'
    for (const m of members) {
      remap.set(m.id, group.id)
      b.nodes.delete(m.id)
    }
    b.nodes.set(group.id, group)
  }
  if (remap.size > 0) b.edges = remapEdges(b.edges, remap)
}

/** Builds the merged graph for the given vantages (unpositioned). */
export function buildOverlay(
  sources: readonly OverlaySource[],
  options: OverlayOptions,
): OverlayGraph {
  const b: Builder = { nodes: new Map(), edges: new Map(), fwd: new Map() }
  let totalResponders = 0
  let shownResponders = 0
  for (const source of sources) {
    totalResponders += source.path.hops.reduce((n, hop) => n + hop.nodes.length, 0)
    addSource(b, source, options.keepIP)
    shownResponders += summarizePathForGraph(
      source.path,
      keepID(source.path, options.keepIP),
    ).visibleNodes
  }
  finishNodes(b)
  for (const edge of b.edges.values()) edge.delayMs = edgeDelay(edge, b.nodes, options.metric)
  if (options.groupVantages) groupSources(b, sources, options.groupVantages)
  const near = options.collapseNear ?? 0
  const far = options.collapseFar ?? 0
  collapseEnds(b, near, far, options.keepIP)
  if (options.groupNetworks) groupByNetwork(b, options.expanded ?? new Set())
  if (options.groupNetworks || near > 0 || far > 0) {
    for (const edge of b.edges.values()) {
      if (edge.delayMs === undefined) edge.delayMs = edgeDelay(edge, b.nodes, options.metric)
    }
  }
  return {
    nodes: Array.from(b.nodes.values()),
    edges: Array.from(b.edges.values()),
    networks: [],
    totalResponders,
    shownResponders,
  }
}

/** Assigns network colour slots in the order networks first appear along the
 * positioned graph (left to right), so neighbouring networks take
 * neighbouring slots. A fifth network and beyond fold into "Other". Pass
 * every network the full overlay holds, so a filter never repaints one. */
export function assignNetworks(nodes: readonly OverlayNode[]): OverlayNetwork[] {
  const ordered = [...nodes]
    .filter((n) => n.networkKey !== undefined && n.kind !== 'source')
    .sort((a, c) => a.layer - c.layer || a.order - c.order)
  const out: OverlayNetwork[] = []
  for (const node of ordered) {
    const key = node.networkKey as string
    if (out.some((n) => n.key === key)) continue
    out.push({
      key,
      asn: node.network?.asn,
      name: networkName(node.network),
      slot: out.length < NETWORK_SLOTS ? out.length + 1 : 0,
    })
  }
  return out
}

export interface OverlayFindings {
  /** The first responder along the path whose forwarding loss meets the threshold. */
  lossOrigin?: OverlayNode
  /** The edge adding the most delay, when it meets the threshold. */
  biggestJump?: OverlayEdge
  /** Vantages whose trace never reached the target. */
  unreached: string[]
  /** Links the engine inferred hidden MPLS routers inside. */
  tunnels: OverlayEdge[]
  /** Addresses a route visits twice. */
  loops: OverlayNode[]
}

export function analyzeOverlay(
  graph: OverlayGraph,
  thresholds: { lossRatio: number; delayMs: number },
): OverlayFindings {
  let lossOrigin: OverlayNode | undefined
  for (const node of graph.nodes) {
    if (node.kind === 'source') continue
    const loss = lossOf(node).ratio
    if (loss < thresholds.lossRatio) continue
    if (
      !lossOrigin ||
      node.layer < lossOrigin.layer ||
      (node.layer === lossOrigin.layer && loss > lossOf(lossOrigin).ratio)
    ) {
      lossOrigin = node
    }
  }
  let biggestJump: OverlayEdge | undefined
  for (const edge of graph.edges) {
    if (edge.delayMs === undefined || edge.delayMs < thresholds.delayMs) continue
    if (!biggestJump || edge.delayMs > (biggestJump.delayMs ?? 0)) biggestJump = edge
  }
  const unreached = new Set<string>()
  for (const edge of graph.edges) {
    if (edge.kind === 'unreached') for (const v of edge.vantages) unreached.add(v)
  }
  return {
    lossOrigin,
    biggestJump,
    unreached: Array.from(unreached),
    tunnels: graph.edges.filter((edge) => edge.mplsTunnel),
    loops: graph.nodes.filter((node) => node.loops && node.loops.length > 0),
  }
}

/** Traceroute-style text for one vantage, one line per TTL. The target of a test between agents is an ID, and the way back
 * leads to the other one of the two: both are named. */
export function tracerouteText(item: PathOverlayItem): string {
  const path = item.path
  const lines = [
    `${item.agent_name ?? item.label} → ${item.peer_agent_name ?? path.target} (${path.target_ip}), ${item.observed_at}`,
  ]
  const byTTL = new Map(path.hops.map((h) => [h.ttl, h.nodes]))
  const last = path.hops.reduce((m, h) => Math.max(m, h.ttl), 0)
  for (let ttl = 1; ttl <= last; ttl++) {
    const nodes = byTTL.get(ttl) ?? []
    if (nodes.length === 0) {
      lines.push(`${String(ttl).padStart(2)}  *`)
      continue
    }
    nodes.forEach((n, i) => {
      const name = n.hostname ? `${n.hostname} (${n.ip})` : n.ip
      const net = n.network?.asn
        ? `AS${n.network.asn}${n.network.name ? ` ${n.network.name}` : ''}`
        : ''
      const rtt = `${n.rtt_min_ms.toFixed(1)}/${n.rtt_avg_ms.toFixed(1)}/${n.rtt_max_ms.toFixed(1)} ms`
      const loss = `${n.received}/${n.sent}`
      const fwd =
        n.forwarding_loss_ratio !== undefined
          ? ` fwd ${Math.round(n.forwarding_loss_ratio * 100)}%`
          : ''
      lines.push(
        `${i === 0 ? String(ttl).padStart(2) : '  '}  ${name.padEnd(40)} ${net.padEnd(28)} ${rtt.padEnd(22)} ${loss}${fwd}`,
      )
    })
  }
  if (!path.destination_reached) lines.push('    the trace stopped before the target')
  return lines.join('\n')
}

/** One way of an agent test: how far it went and the networks it crossed. */
export interface WayRoute {
  hops: number
  networks: { key: string; name: string }[]
  reached: boolean
}

function wayRoute(path: Path): WayRoute {
  const hops = [...(path.hops ?? [])].sort((a, b) => a.ttl - b.ttl)
  const networks: { key: string; name: string }[] = []
  for (const hop of hops) {
    const network = (hop.nodes ?? []).find((n) => n.network)?.network
    const key = networkKeyOf(network)
    if (key && networks[networks.length - 1]?.key !== key) {
      networks.push({ key, name: networkName(network) })
    }
  }
  return {
    hops: hops.length > 0 ? hops[hops.length - 1].ttl : 0,
    networks,
    reached: Boolean(path.destination_reached),
  }
}

/**
 * eachWay reads a two-way agent test's two directions, so the view can say
 * whether the route back crosses the networks of the route out in reverse.
 * symmetric is undefined when neither way crossed a named network (a route
 * inside private address space), because then there is nothing to compare.
 */
export function eachWay(
  items: readonly { direction?: 'forward' | 'reverse'; path: Path }[],
): { forward: WayRoute; reverse: WayRoute; symmetric?: boolean } | undefined {
  const out = items.find((i) => i.direction === 'forward')
  const back = items.find((i) => i.direction === 'reverse')
  if (!out || !back) return undefined
  const forward = wayRoute(out.path)
  const reverse = wayRoute(back.path)
  if (forward.networks.length === 0 && reverse.networks.length === 0) {
    return { forward, reverse }
  }
  const there = forward.networks.map((n) => n.key).join('>')
  const backAgain = [...reverse.networks]
    .reverse()
    .map((n) => n.key)
    .join('>')
  return { forward, reverse, symmetric: there === backAgain }
}
