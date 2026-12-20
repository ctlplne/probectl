// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { PathOverlayItem } from '../api/paths'
import type { HopGeo } from '../api/sdk.gen'

/** Light in fibre covers about 200 km a millisecond, so a round trip over a
 * distance of d km takes at least d / 100 ms. */
export const ROUND_TRIP_KM_PER_MS = 100

/** A measured time may undercut the bound by this share before it is called
 * impossible: fibre runs, refraction and clocks are not exact. */
const MARGIN = 0.9

/** Shorter distances are left alone: their bound is a few milliseconds,
 * inside a trace's own measurement noise. */
const MIN_DISTANCE_KM = 300

const EARTH_RADIUS_KM = 6371

/** Two located hops on one vantage's route that cannot both be where the
 * geolocation puts them: the later one answered sooner than light in fibre
 * could reach it from the earlier one and back. */
export interface GeoConflict {
  vantage: string
  near: { ip: string; place: string }
  far: { ip: string; place: string; rttMs: number }
  distanceKm: number
  /** The shortest possible round trip between the two places. */
  minimumMs: number
}

/** Great-circle distance in kilometres. */
export function distanceKm(a: Pick<HopGeo, 'lat' | 'lon'>, b: Pick<HopGeo, 'lat' | 'lon'>) {
  const rad = Math.PI / 180
  const dLat = (b.lat - a.lat) * rad
  const dLon = (b.lon - a.lon) * rad
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin(dLon / 2) ** 2
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(h)))
}

function place(geo: HopGeo) {
  return [geo.city, geo.country].filter(Boolean).join(', ') || `${geo.lat}, ${geo.lon}`
}

function located(geo?: HopGeo): geo is HopGeo {
  return (
    geo !== undefined &&
    Number.isFinite(geo.lat) &&
    Number.isFinite(geo.lon) &&
    !(geo.lat === 0 && geo.lon === 0)
  )
}

/**
 * Checks each vantage's route for a located hop that answered sooner than
 * physics allows after an earlier located hop. The probe reaching the later
 * hop has passed the earlier one, so its round trip from the vantage can be
 * no shorter than the round trip between the two places, whatever the
 * earlier router's own reply time was. One conflict per later hop (the
 * largest), the first vantage that shows it.
 */
export function geoConflicts(items: readonly PathOverlayItem[]): GeoConflict[] {
  const byFar = new Map<string, GeoConflict>()
  for (const item of items) {
    const hops = item.path.hops
      .flatMap((hop) =>
        hop.nodes
          .filter((node) => node.received > 0 && located(node.geo))
          .map((node) => ({ ttl: hop.ttl, node, geo: node.geo as HopGeo })),
      )
      .sort((a, c) => a.ttl - c.ttl)
    for (const far of hops) {
      for (const near of hops) {
        if (near.ttl >= far.ttl || near.node.ip === far.node.ip) continue
        const km = distanceKm(near.geo, far.geo)
        if (km < MIN_DISTANCE_KM) continue
        const minimumMs = km / ROUND_TRIP_KM_PER_MS
        if (far.node.rtt_min_ms >= minimumMs * MARGIN) continue
        const known = byFar.get(far.node.ip)
        if (known && known.minimumMs - known.far.rttMs >= minimumMs - far.node.rtt_min_ms) continue
        byFar.set(far.node.ip, {
          vantage: item.vantage,
          near: { ip: near.node.ip, place: place(near.geo) },
          far: { ip: far.node.ip, place: place(far.geo), rttMs: far.node.rtt_min_ms },
          distanceKm: km,
          minimumMs,
        })
      }
    }
  }
  return Array.from(byFar.values())
}
