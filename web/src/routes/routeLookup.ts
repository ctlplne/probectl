// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { BGPASPathEvent, BGPASPathStage, BGPWatchedPrefix } from '../api/sdk.gen'

/**
 * The prefix a person means: a prefix as it is, or the block that an address is routed in. The
 * internet carries no IPv4 route smaller than a /24 and no IPv6 route smaller than a /48.
 */
export function prefixMeant(text: string): string | undefined {
  const [address, length, more] = text.trim().split('/')
  if (more !== undefined || !address) return undefined
  const v4 = address.split('.').map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : 256))
  if (v4.length === 4 && v4.every((part) => part < 256)) {
    const bits = length === undefined ? 24 : bitsOf(length, 32)
    return bits === undefined ? undefined : `${masked(v4, 8, bits).join('.')}/${bits}`
  }
  const v6 = groupsOf(address)
  if (!v6) return undefined
  const bits = length === undefined ? 48 : bitsOf(length, 128)
  return bits === undefined ? undefined : `${compressed(masked(v6, 16, bits))}/${bits}`
}

function bitsOf(text: string, most: number): number | undefined {
  const bits = /^\d{1,3}$/.test(text) ? Number(text) : most + 1
  return bits <= most ? bits : undefined
}

/** Clears every bit after the first ones, in parts of the given width. */
function masked(parts: number[], width: number, bits: number): number[] {
  return parts.map((part, index) => {
    const kept = Math.min(width, Math.max(0, bits - index * width))
    return part - (part % 2 ** (width - kept))
  })
}

function groupsOf(address: string): number[] | undefined {
  const halves = address.toLowerCase().split('::')
  if (halves.length > 2 || !/^[0-9a-f:]+$/.test(address.toLowerCase())) return undefined
  const [head, tail] = halves.map((half) => (half === '' ? [] : half.split(':')))
  const missing = 8 - head.length - (tail?.length ?? 0)
  if (tail === undefined ? missing !== 0 : missing < 1) return undefined
  const groups = [...head, ...Array<string>(missing).fill('0'), ...(tail ?? [])]
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return undefined
  return groups.map((group) => parseInt(group, 16))
}

/** The one spelling of an IPv6 address (RFC 5952): the longest run of zero groups becomes "::". */
function compressed(groups: number[]): string {
  let start = -1
  let length = 1
  for (let at = 0; at < groups.length; at++) {
    let end = at
    while (end < groups.length && groups[end] === 0) end++
    if (end - at > length) [start, length] = [at, end - at]
    if (end > at) at = end
  }
  const text = (part: number[]) => part.map((group) => group.toString(16)).join(':')
  if (start < 0) return text(groups)
  return `${text(groups.slice(0, start))}::${text(groups.slice(start + length))}`
}

/** The networks a path crosses, first to last, each once however often it is repeated. */
export function networksOf(stage: BGPASPathStage | undefined): number[] {
  const all = (stage?.segments ?? []).flatMap((segment) => segment.Values)
  return all.filter((asn, index) => asn !== all[index - 1])
}

export interface PathNow {
  /** The networks between whoever looks and the one that announces: none for a direct path. */
  through: number[]
  /** The networks that get there this way. */
  from: number[]
}

/**
 * The ways in use now, the most used first: each vantage's newest event decides. Every
 * network's own path begins with itself, so paths are told apart by what lies between.
 */
export function pathsNow(events: BGPASPathEvent[]): PathNow[] {
  const newest = new Map<string, BGPASPathEvent>()
  for (const event of events) {
    if (!event.public_source || event.public_source.coverage) continue
    const known = newest.get(event.vantage)
    if (!known || momentOf(event) > momentOf(known)) newest.set(event.vantage, event)
  }
  const paths = new Map<string, PathNow>()
  for (const event of newest.values()) {
    const networks = networksOf(event.current)
    if (event.kind === 'withdrawal' || networks.length === 0) continue
    const through = networks.slice(1, -1)
    const known = paths.get(through.join(' ')) ?? { through, from: [] }
    if (!known.from.includes(networks[0])) known.from.push(networks[0])
    paths.set(through.join(' '), known)
  }
  return [...paths.values()].sort(
    (a, b) => b.from.length - a.from.length || a.through.length - b.through.length,
  )
}

export function momentOf(event: BGPASPathEvent): number {
  return Date.parse(event.original_clock ?? event.observed_at)
}

/** What happened to the routes, newest first. A look at the whole table is not an event. */
export function routeChanges(events: BGPASPathEvent[]): BGPASPathEvent[] {
  return events
    .filter((event) => event.kind !== 'baseline' && event.kind !== 'coverage_gap')
    .sort((a, b) => momentOf(b) - momentOf(a))
}

export type PrefixState =
  | 'reading'
  | 'hijack'
  | 'invalid'
  | 'gone'
  | 'carried'
  | 'parts'
  | 'few'
  | 'unmeasured'
  | 'unheard'
  | 'blind'
  | 'fine'

/** The worst thing that is true about a prefix right now, at the own routers or at a public table. */
export function prefixState(item: BGPWatchedPrefix): PrefixState {
  if (item.findings.some((finding) => finding.kind === 'unexpected_origin')) return 'hijack'
  const origins = [...item.origins, ...item.routers.flatMap((router) => router.origins)]
  if (origins.some((origin) => origin.rpki === 'invalid')) return 'invalid'
  if (item.findings.some((finding) => finding.kind === 'rpki_invalid')) return 'invalid'
  if (item.findings.some((finding) => finding.kind === 'no_route')) return 'gone'
  if (!item.latest) {
    if (item.routers.length === 0) return 'reading'
    if (item.routers.every((router) => !router.connected)) return 'blind'
    if (item.routers.some((router) => router.origins.length > 0)) return 'fine'
    // A router that does not tell of its own networks may well announce it.
    return item.routers.every((router) => router.tells_own) ? 'gone' : 'unheard'
  }
  const counts = item.latest.counts
  if (!counts) return 'unmeasured'
  if (counts.visible_peers === 0) {
    if (isWatched(item)) return 'gone'
    return item.larger ? 'carried' : item.smaller_count > 0 ? 'parts' : 'gone'
  }
  const share = (counts.visible_peers * 10_000) / counts.eligible_peers
  return share < item.minimum_visible_basis_points ? 'few' : 'fine'
}

/** Whether anyone is told about the prefix, or it was only looked up. */
export function isWatched(item: BGPWatchedPrefix): boolean {
  return (
    item.alert_on_origin ||
    item.alert_on_rpki_invalid ||
    item.alert_on_loss ||
    item.alert_on_partial ||
    item.alert_on_path
  )
}

/** Who announces a prefix, at a public table and at the own routers. */
export function announcers(item: BGPWatchedPrefix): BGPWatchedPrefix['origins'] {
  const all = [...item.origins, ...item.routers.flatMap((router) => router.origins)]
  return all.filter((origin, at) => all.findIndex((other) => other.asn === origin.asn) === at)
}

/** The network numbers in a text such as "AS64500, 64501", or nothing when one is no number. */
export function parseNetworks(text: string): number[] | undefined {
  const out: number[] = []
  for (const part of text.split(/[\s,]+/).filter((piece) => piece !== '')) {
    const digits = part.replace(/^as/i, '')
    const asn = /^\d{1,10}$/.test(digits) ? Number(digits) : 0
    if (asn < 1 || asn > 4_294_967_295) return undefined
    if (!out.includes(asn)) out.push(asn)
  }
  return out
}
