// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { Path, PathOverlayItem } from '../api/paths'

/** A place takes much longer than another one when it takes this much more, and a fifth of the way. */
const MORE_MS = 10
const MORE_SHARE = 0.2

/** The fastest answer of each station that answered, in the order of the way. */
function stations(path: Path): { name: string; ms: number }[] {
  return [...path.hops]
    .sort((a, b) => a.ttl - b.ttl)
    .flatMap((hop) => {
      const answered = hop.nodes.filter((node) => node.received > 0)
      if (answered.length === 0) return []
      const fastest = answered.reduce((a, b) => (b.rtt_min_ms < a.rtt_min_ms ? b : a))
      return [{ name: fastest.hostname ?? fastest.ip, ms: fastest.rtt_min_ms }]
    })
}

export interface PlacesCompared {
  slow: string
  fast: string
  slowMs: number
  moreMs: number
  /** The link on the slow place's way that adds the most. */
  link?: { from: string; to: string; ms: number }
}

/**
 * Sets the slowest place against the fastest one, when several trace the way to one target. Each way
 * can be free of faults by itself, and one office still waits twice as long as the other.
 */
export function comparePlaces(items: readonly PathOverlayItem[]): PlacesCompared | undefined {
  const target = items[0]?.path.target
  const ways = items
    .filter((item) => item.path.destination_reached && item.path.target === target)
    .map((item) => ({ label: item.label.replace(/^Agent /, ''), way: stations(item.path) }))
    .filter((place) => place.way.length > 0)
    .map((place) => ({ ...place, ms: place.way[place.way.length - 1].ms }))
    .sort((a, b) => a.ms - b.ms)
  if (ways.length < 2) return undefined
  const [fast, slow] = [ways[0], ways[ways.length - 1]]
  const moreMs = slow.ms - fast.ms
  if (moreMs < MORE_MS || moreMs < fast.ms * MORE_SHARE) return undefined
  const links = slow.way.slice(1).map((station, i) => ({
    from: slow.way[i].name,
    to: station.name,
    ms: station.ms - slow.way[i].ms,
  }))
  const link = links.reduce<(typeof links)[number] | undefined>(
    (longest, each) => (each.ms > (longest?.ms ?? 0) ? each : longest),
    undefined,
  )
  return { slow: slow.label, fast: fast.label, slowMs: slow.ms, moreMs, ...(link ? { link } : {}) }
}
