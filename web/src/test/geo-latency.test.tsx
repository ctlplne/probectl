// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import { screen, within } from '@testing-library/react'
import { renderApp } from './renderApp'
import type { HopNode, PathOverlayItem } from '../api/paths'
import { distanceKm, geoConflicts } from '../viz/geoLatency'

const ASHBURN = { lat: 38.95, lon: -77.45, city: 'Ashburn', country: 'US' }
const SAN_FRANCISCO = { lat: 37.77, lon: -122.41, city: 'San Francisco', country: 'US' }
const BALTIMORE = { lat: 39.29, lon: -76.61, city: 'Baltimore', country: 'US' }

function hop(ip: string, rttMin: number, geo?: typeof ASHBURN): HopNode {
  return {
    ip,
    sent: 3,
    received: 3,
    loss_ratio: 0,
    rtt_min_ms: rttMin,
    rtt_avg_ms: rttMin + 1,
    rtt_max_ms: rttMin + 2,
    ...(geo ? { geo } : {}),
  }
}

function item(hops: HopNode[], vantage = 'control_plane'): PathOverlayItem {
  return {
    vantage,
    label: vantage,
    round_id: 'r1',
    observed_at: '2026-06-04T12:00:00Z',
    path: {
      target: hops[hops.length - 1].ip,
      target_ip: hops[hops.length - 1].ip,
      mode: 'icmp',
      max_hops: 30,
      trace_count: 3,
      destination_reached: true,
      vantage: 'control_plane',
      hops: hops.map((node, i) => ({ ttl: i + 1, nodes: [node] })),
      links: [],
    },
  }
}

describe('geo-latency check', () => {
  test('measures great-circle distance', () => {
    expect(distanceKm(ASHBURN, ASHBURN)).toBe(0)
    // Ashburn to San Francisco is about 3,880 km.
    expect(distanceKm(ASHBURN, SAN_FRANCISCO)).toBeGreaterThan(3850)
    expect(distanceKm(ASHBURN, SAN_FRANCISCO)).toBeLessThan(3910)
  })

  test('a hop that answers faster than light from an earlier hop allows is named', () => {
    const conflicts = geoConflicts([
      item([hop('10.0.0.1', 1), hop('192.0.2.9', 13, ASHBURN), hop('1.1.1.1', 17, SAN_FRANCISCO)]),
    ])
    expect(conflicts).toHaveLength(1)
    expect(conflicts[0]).toMatchObject({
      vantage: 'control_plane',
      near: { ip: '192.0.2.9', place: 'Ashburn, US' },
      far: { ip: '1.1.1.1', place: 'San Francisco, US', rttMs: 17 },
    })
    expect(conflicts[0].minimumMs).toBeGreaterThan(38)
  })

  test('a slow earlier router cannot cause a false alarm, nor can a short distance', () => {
    // The near router answers its own probes slowly (90 ms), so the link
    // looks negative, but the far hop's 70 ms is plenty for 3,880 km.
    expect(
      geoConflicts([item([hop('192.0.2.9', 90, ASHBURN), hop('1.1.1.1', 70, SAN_FRANCISCO)])]),
    ).toEqual([])
    // Ashburn to Baltimore is under 300 km: within measurement noise.
    expect(
      geoConflicts([item([hop('192.0.2.9', 13, ASHBURN), hop('192.0.2.10', 13, BALTIMORE)])]),
    ).toEqual([])
  })

  test('says so under Where it breaks', async () => {
    // The fixture places 192.0.2.9 in Ashburn and 1.1.1.1, 4 ms further on,
    // in San Francisco.
    renderApp('/path')
    await screen.findByRole('group', { name: /network path to 1\.1\.1\.1 from 2 vantages/i })
    const breaks = screen.getByRole('region', { name: 'Where it breaks' })
    expect(breaks).toHaveTextContent(
      /Location check: 1\.1\.1\.1 is placed in San Francisco, US, 3,8\d\d km from 192\.0\.2\.9 in Ashburn, US, yet answered in 17 ms\. Light in fibre needs at least 3\d ms for that round trip/,
    )
    expect(
      within(screen.getByRole('group', { name: /network path to 1\.1\.1\.1/i })).getByRole(
        'button',
        { name: /target 1\.1\.1\.1.*its location does not fit its response time/i },
      ),
    ).toBeInTheDocument()
  })
})
