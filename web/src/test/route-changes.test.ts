// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { HopNode, Path } from '../api/paths'
import { networkPath, roundChanges, routeChange } from '../viz/routeChanges'

const TARGET = '203.0.113.9'

function hop(ip: string, asn?: number): HopNode {
  return {
    ip,
    sent: 3,
    received: 3,
    loss_ratio: 0,
    rtt_min_ms: 1,
    rtt_avg_ms: 1,
    rtt_max_ms: 1,
    ...(asn ? { network: { asn, name: `NET-${asn}` } } : {}),
  }
}

/** Each entry is one TTL's responders, [ip, asn?]. */
function route(ttls: Array<Array<[string, number?]>>): Path {
  return {
    target: TARGET,
    target_ip: TARGET,
    mode: 'icmp',
    max_hops: 30,
    trace_count: 3,
    destination_reached: ttls.some((ips) => ips.some(([ip]) => ip === TARGET)),
    vantage: 'control_plane',
    hops: ttls.map((ips, i) => ({ ttl: i + 1, nodes: ips.map(([ip, asn]) => hop(ip, asn)) })),
    links: [],
  }
}

const base = route([
  [['10.0.0.1']],
  [['198.51.100.1', 64501]],
  [['192.0.2.1', 64500]],
  [[TARGET, 64511]],
])

describe('route changes between rounds', () => {
  test('the same route is no change', () => {
    expect(routeChange(base, base)).toBeUndefined()
  })

  test('a different network path is named first', () => {
    const via = route([
      [['10.0.0.1']],
      [['198.51.100.1', 64501]],
      [['192.0.2.77', 64502]],
      [[TARGET, 64511]],
    ])
    expect(networkPath(base)).toEqual([64501, 64500, 64511])
    expect(routeChange(base, via)).toEqual({
      kind: 'networks',
      text: 'network path changed: AS64501 → AS64500 → AS64511 became AS64501 → AS64502 → AS64511',
    })
  })

  test('a longer route in the same networks is a hop count change', () => {
    const longer = route([
      [['10.0.0.1']],
      [['198.51.100.1', 64501]],
      [['198.51.100.2', 64501]],
      [['192.0.2.1', 64500]],
      [[TARGET, 64511]],
    ])
    expect(routeChange(base, longer)).toEqual({
      kind: 'hop_count',
      text: 'hop count changed: 4 became 5',
    })
  })

  test('other routers at the same hops, same networks and length, is a route change', () => {
    const swapped = route([
      [['10.0.0.1']],
      [['198.51.100.9', 64501]],
      [['192.0.2.1', 64500]],
      [[TARGET, 64511]],
    ])
    expect(routeChange(base, swapped)).toEqual({
      kind: 'responders',
      text: 'route changed at hop 2',
    })
  })

  test('a hop that answered in only one round is not a change', () => {
    // Hop 2 (AS64501) rate-limited its replies in one round: neither its
    // network nor its router counts, since they are compared only at hops
    // that answered in both rounds.
    const silent = route([[['10.0.0.1']], [], [['192.0.2.1', 64500]], [[TARGET, 64511]]])
    expect(routeChange(silent, base)).toBeUndefined()
    expect(routeChange(base, silent)).toBeUndefined()
  })

  test('each round is compared with the one before it in time', () => {
    const rounds = [
      { id: 'r3', observed_at: '2026-06-04T12:00:00Z', path: base },
      { id: 'r1', observed_at: '2026-06-04T11:00:00Z', path: base },
      {
        id: 'r2',
        observed_at: '2026-06-04T11:30:00Z',
        path: route([
          [['10.0.0.1']],
          [['198.51.100.9', 64501]],
          [['192.0.2.1', 64500]],
          [[TARGET, 64511]],
        ]),
      },
    ]
    const changes = roundChanges(rounds)
    expect(Array.from(changes.keys())).toEqual(['r2', 'r3'])
    expect(changes.get('r2')?.text).toBe('route changed at hop 2')
  })
})
