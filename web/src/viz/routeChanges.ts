// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { HopNode, Path, PathSnapshot } from '../api/paths'

/** How a round's route differs from the round before it, most telling first:
 * the networks it crosses, how many hops it takes, or which routers answer. */
export interface RouteChange {
  kind: 'networks' | 'hop_count' | 'responders'
  /** In words, e.g. "network path changed: AS64501 → AS64500 became AS64501". */
  text: string
}

const MAX_NAMED = 6

/** The networks the route crosses, in order, each named once. */
export function networkPath(path: Path): number[] {
  const out: number[] = []
  for (const hop of [...path.hops].sort((a, c) => a.ttl - c.ttl)) {
    const asns = Array.from(
      new Set(hop.nodes.map((n) => n.network?.asn).filter((asn): asn is number => Boolean(asn))),
    ).sort((a, c) => a - c)
    for (const asn of asns) if (!out.includes(asn)) out.push(asn)
  }
  return out
}

/** The hop the target answered at; a route that stopped short counts its
 * last answering hop, and says so. */
function hopCount(path: Path): string {
  const reached = path.hops.find((h) => h.nodes.some((n) => n.ip === path.target_ip))
  if (reached) return String(reached.ttl)
  const last = path.hops.reduce((m, h) => (h.nodes.length > 0 ? Math.max(m, h.ttl) : m), 0)
  return `${last} (stopped short)`
}

function named(asns: number[]): string {
  if (asns.length === 0) return 'no public network'
  const shown = asns.slice(0, MAX_NAMED).map((asn) => `AS${asn}`)
  return `${shown.join(' → ')}${asns.length > MAX_NAMED ? ' → …' : ''}`
}

/** Each answering hop's routers, or networks, by TTL. */
function byTTL(path: Path, key: (n: HopNode) => string | undefined): Map<number, string[]> {
  return new Map(
    path.hops
      .filter((h) => h.nodes.length > 0)
      .map((h) => [
        h.ttl,
        Array.from(new Set(h.nodes.map(key).filter(Boolean) as string[])).sort(),
      ]),
  )
}

/** The hops that answered in both rounds where `key` differs. A hop that
 * answered in only one round is left out: a router that rate-limited its
 * replies in one round is not a route change. */
function differingHops(before: Path, after: Path, key: (n: HopNode) => string | undefined) {
  const a = byTTL(before, key)
  const hops: number[] = []
  for (const [ttl, values] of byTTL(after, key)) {
    const was = a.get(ttl)
    if (was && was.join(',') !== values.join(',')) hops.push(ttl)
  }
  return hops.sort((x, y) => x - y)
}

/** Whether `part` appears within `whole` in order. */
function within(part: number[], whole: number[]) {
  let i = 0
  for (const asn of whole) if (asn === part[i]) i++
  return i === part.length
}

const asnOf = (n: HopNode) => (n.network?.asn ? String(n.network.asn) : undefined)
const ipOf = (n: HopNode) => n.ip

/** What changed between two rounds of one vantage, or undefined. When the
 * route's length is unchanged, hops are compared where both rounds got an
 * answer, networks first, then routers. When its length changed, the
 * networks it crosses are compared whole; a route that only lost or gained
 * networks, or crosses the same ones, is a hop count change. */
export function routeChange(before: Path, after: Path): RouteChange | undefined {
  const was = networkPath(before)
  const now = networkPath(after)
  const networks = {
    kind: 'networks' as const,
    text: `network path changed: ${named(was)} became ${named(now)}`,
  }
  const hopsBefore = hopCount(before)
  const hopsAfter = hopCount(after)
  if (hopsBefore !== hopsAfter) {
    if (!within(was, now) && !within(now, was)) return networks
    return { kind: 'hop_count', text: `hop count changed: ${hopsBefore} became ${hopsAfter}` }
  }
  if (differingHops(before, after, asnOf).length > 0) return networks
  const hops = differingHops(before, after, ipOf)
  if (hops.length === 0) return undefined
  const listed = hops.slice(0, MAX_NAMED).join(', ')
  return {
    kind: 'responders',
    text: `route changed at ${hops.length === 1 ? 'hop' : 'hops'} ${listed}${hops.length > MAX_NAMED ? ', …' : ''}`,
  }
}

/** Each round's change from the round before it (in time), by round ID. */
export function roundChanges(rounds: readonly PathSnapshot[]): Map<string, RouteChange> {
  const ordered = [...rounds].sort((a, c) => Date.parse(a.observed_at) - Date.parse(c.observed_at))
  const changes = new Map<string, RouteChange>()
  for (let i = 1; i < ordered.length; i++) {
    const change = routeChange(ordered[i - 1].path, ordered[i].path)
    if (change) changes.set(ordered[i].id, change)
  }
  return changes
}
