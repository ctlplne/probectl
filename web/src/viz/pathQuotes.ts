// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { HopNode, PathOverlayItem } from '../api/paths'
import type { OverlayGraph } from './pathOverlay'

/** The per-hop behaviours' standard names (RFC 2474, 2597, 3246, 5865). */
const DSCP_NAMES: Readonly<Record<number, string>> = {
  0: 'CS0',
  8: 'CS1',
  10: 'AF11',
  12: 'AF12',
  14: 'AF13',
  16: 'CS2',
  18: 'AF21',
  20: 'AF22',
  22: 'AF23',
  24: 'CS3',
  26: 'AF31',
  28: 'AF32',
  30: 'AF33',
  32: 'CS4',
  34: 'AF41',
  36: 'AF42',
  38: 'AF43',
  40: 'CS5',
  44: 'VA',
  46: 'EF',
  48: 'CS6',
  56: 'CS7',
}

/** "EF (46)", or the bare number for a code point without a name. */
export function dscpWords(dscp: number): string {
  const name = DSCP_NAMES[dscp]
  return name ? `${name} (${dscp})` : String(dscp)
}

/** The DSCP in a TOS byte's top six bits (the low two are ECN). */
export const dscpOf = (tos: number) => tos >> 2

/** Where a vantage's probes stopped carrying the DSCP they left with. */
export interface Remark {
  vantage: string
  sent: number
  seen: number
  /** An earlier hop that still received the original marking, if one quoted it. */
  from?: string
  at: string
}

/** Where a vantage's probes' source address was translated. */
export interface Translation {
  vantage: string
  original: string
  translated: string
  /** An earlier hop that still received the original source, if one quoted it. */
  from?: string
  at: string
}

/** A router that refused a probe as too big for its next link. */
export interface MTULimit {
  vantage: string
  router: string
  /** The next link's MTU; 0 when the router did not name it. */
  mtu: number
}

/** One vantage's path-MTU result. */
export interface MTUResult {
  vantage: string
  bytes: number
  reached: boolean
  /** The vantage's own link MTU, when below 1500 bytes. */
  link?: number
}

export interface QuoteFindings {
  remarks: Remark[]
  translations: Translation[]
  limits: MTULimit[]
  results: MTUResult[]
}

interface Quote {
  ttl: number
  node: HopNode
}

/** The responders that quoted the probe, in the order the route meets them. */
function quoting(item: PathOverlayItem, field: 'quoted_tos' | 'quoted_source'): Quote[] {
  return [...item.path.hops]
    .sort((a, c) => a.ttl - c.ttl)
    .flatMap((hop) =>
      hop.nodes
        .filter((node) => node[field] !== undefined && node[field] !== '')
        .map((node) => ({ ttl: hop.ttl, node })),
    )
}

/** The last quote before the given TTL that still carried the original. */
function lastOriginal(quotes: Quote[], ttl: number, same: (q: Quote) => boolean) {
  return quotes.filter((q) => q.ttl < ttl && same(q)).at(-1)?.node.ip
}

function remarkOf(item: PathOverlayItem): Remark | undefined {
  const sent = item.path.probe_dscp
  if (sent === undefined) return undefined
  const quotes = quoting(item, 'quoted_tos')
  const kept = (q: Quote) => dscpOf(q.node.quoted_tos ?? 0) === sent
  const changed = quotes.find((q) => !kept(q))
  if (!changed) return undefined
  const from = lastOriginal(quotes, changed.ttl, kept)
  const seen = dscpOf(changed.node.quoted_tos ?? 0)
  return { vantage: item.vantage, sent, seen, ...(from ? { from } : {}), at: changed.node.ip }
}

function translationOf(item: PathOverlayItem): Translation | undefined {
  const quotes = quoting(item, 'quoted_source')
  const original = quotes[0]?.node.quoted_source
  if (!original) return undefined
  const kept = (q: Quote) => q.node.quoted_source === original
  const changed = quotes.find((q) => !kept(q))
  if (!changed) return undefined
  const from = lastOriginal(quotes, changed.ttl, kept)
  return {
    vantage: item.vantage,
    original,
    translated: changed.node.quoted_source ?? '',
    ...(from ? { from } : {}),
    at: changed.node.ip,
  }
}

/**
 * What the routers' quotes and the path-MTU probe say about each vantage's
 * route: where the probes' DSCP marking changed, where their source address
 * was translated, and where a link refused a larger packet. Only the first
 * change of each kind per vantage is named: after it, every hop shows it.
 */
export function quoteFindings(items: readonly PathOverlayItem[]): QuoteFindings {
  const out: QuoteFindings = { remarks: [], translations: [], limits: [], results: [] }
  for (const item of items) {
    const remark = remarkOf(item)
    if (remark) out.remarks.push(remark)
    const translation = translationOf(item)
    if (translation) out.translations.push(translation)
    const mtu = item.path.mtu
    if (!mtu) continue
    out.results.push({
      vantage: item.vantage,
      bytes: mtu.bytes,
      reached: mtu.reached,
      ...(mtu.link_mtu ? { link: mtu.link_mtu } : {}),
    })
    for (const drop of mtu.drops ?? [])
      out.limits.push({ vantage: item.vantage, router: drop.ip, mtu: drop.mtu })
  }
  return out
}

/**
 * Where the findings sit on the drawn graph: short marks on the links where a
 * change happened ("DSCP", "NAT", "MTU 1400"), by edge ID, and what happened
 * at each hop in words, by address.
 */
export function quoteNotes(graph: OverlayGraph, quotes: QuoteFindings) {
  const edges = new Map<string, string[]>()
  const nodes = new Map<string, string[]>()
  const note = (map: Map<string, string[]>, key: string | undefined, text: string) => {
    if (key) map.set(key, [...(map.get(key) ?? []), text])
  }
  const idOf = (ip: string) =>
    graph.nodes.find((n) => n.ip === ip && (n.kind === 'hop' || n.kind === 'destination'))?.id
  const into = (vantage: string, at: string, from?: string) =>
    graph.edges.find(
      (e) => e.to === idOf(at) && (!from || e.from === idOf(from)) && e.vantages.includes(vantage),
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
}

/** A finding line for one vantage's path-MTU result, or nothing to say. */
export function mtuResultWords(result: MTUResult, vantage: string): string | undefined {
  if (!result.reached)
    return `No Don't-Fragment probe from ${vantage} got through at the sizes tried, though small probes reached the target: an MTU black hole, or a filter on large packets.`
  if (result.bytes >= 1500) return undefined
  return result.link === result.bytes
    ? `Path MTU from ${vantage}: ${result.bytes} bytes, the MTU of its own link.`
    : `Path MTU from ${vantage}: ${result.bytes} bytes.`
}

/** A finding line for a router that refused a probe as too big. */
export function mtuLimitWords(limit: MTULimit, vantage: string): string {
  return limit.mtu > 0
    ? `MTU: ${limit.router} forwards at most ${limit.mtu} bytes on its next link (it refused a larger probe from ${vantage} with "fragmentation needed").`
    : `MTU: ${limit.router} refused a probe from ${vantage} as too big for its next link, without saying how big a packet that link carries.`
}
