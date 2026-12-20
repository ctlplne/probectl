// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { HopNode, Path } from '../api/paths'
import { buildOverlay, sourceID, type OverlaySource } from '../viz/pathOverlay'

const TARGET = '203.0.113.9'

function node(ip: string, rtt: number): HopNode {
  return {
    ip,
    sent: 3,
    received: 3,
    loss_ratio: 0,
    rtt_min_ms: rtt,
    rtt_avg_ms: rtt,
    rtt_max_ms: rtt,
  }
}

/** A single-file route that reaches the target. */
function route(ips: string[]): Path {
  const all = [...ips, TARGET]
  return {
    target: TARGET,
    target_ip: TARGET,
    mode: 'icmp',
    max_hops: 30,
    trace_count: 3,
    destination_reached: true,
    vantage: 'control_plane',
    hops: all.map((ip, i) => ({ ttl: i + 1, nodes: [node(ip, i + 1)] })),
    links: all.slice(0, -1).map((ip, i) => ({ ttl: i + 1, from: ip, to: all[i + 1] })),
  }
}

const SIX = ['10.0.0.1', '10.0.0.2', '198.51.100.1', '198.51.100.2', '192.0.2.1']
const source = (path: Path, vantage = 'control_plane'): OverlaySource => ({
  vantage,
  label: vantage,
  path,
})

function build(sources: OverlaySource[], near: number, far: number, keepIP?: string) {
  return buildOverlay(sources, {
    metric: 'min',
    groupNetworks: false,
    collapseNear: near,
    collapseFar: far,
    keepIP,
  })
}

describe('collapsing the ends of the route', () => {
  test('the first hops after a vantage become one node, joined to the rest', () => {
    const graph = build([source(route(SIX))], 2, 0)
    const start = graph.nodes.find((n) => n.end === 'near')
    expect(start?.label).toBe('2 hops')
    expect(start?.members?.map((m) => m.ip)).toEqual(['10.0.0.1', '10.0.0.2'])
    expect(graph.nodes.some((n) => n.ip === '10.0.0.1')).toBe(false)
    expect(graph.edges.map((e) => `${e.from}->${e.to}`)).toEqual(
      expect.arrayContaining([
        `${sourceID('control_plane')}->${start?.id}`,
        `${start?.id}->ip:198.51.100.1`,
      ]),
    )
  })

  test('the last hops before the target become one node; the target stays', () => {
    const graph = build([source(route(SIX))], 0, 3)
    const end = graph.nodes.find((n) => n.end === 'far')
    expect(end?.members?.map((m) => m.ip)).toEqual(['198.51.100.2', '192.0.2.1'])
    expect(graph.nodes.some((n) => n.kind === 'destination')).toBe(true)
  })

  test('a single hop is not collapsed, nor a responder the reader selected', () => {
    expect(build([source(route(SIX))], 0, 2).nodes.some((n) => n.end)).toBe(false)
    expect(build([source(route(SIX))], 2, 0, '10.0.0.2').nodes.some((n) => n.end)).toBe(false)
  })

  test('a hop two vantages share collapses only when it is near the start for both', () => {
    // The shared 198.51.100.1 is hop 3 from the control plane, hop 2 from the agent.
    const agent = route(['10.9.0.1', '198.51.100.1', '198.51.100.2', '192.0.2.1'])
    const graph = build([source(route(SIX)), source(agent, 'agent:a')], 2, 0)
    expect(graph.nodes.some((n) => n.ip === '198.51.100.1')).toBe(true)
    const starts = graph.nodes.filter((n) => n.end === 'near')
    expect(starts.map((n) => n.members?.map((m) => m.ip))).toEqual([['10.0.0.1', '10.0.0.2']])
  })
})
