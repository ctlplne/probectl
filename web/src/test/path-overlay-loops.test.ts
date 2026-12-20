// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { HopNode, Path } from '../api/paths'
import { analyzeOverlay, buildOverlay, routingLoops } from '../viz/pathOverlay'

const TARGET = '203.0.113.9'

function node(ip: string, rtt = 5): HopNode {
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

/** A trace: each entry is one TTL's responders; links follow one flow along
 * the first responder of each TTL unless given. */
function trace(
  ttls: string[][],
  options: { links?: Array<[number, string, string]>; extra?: Partial<Path> } = {},
): Path {
  const hops = ttls.map((ips, i) => ({ ttl: i + 1, nodes: ips.map((ip) => node(ip, i + 1)) }))
  const links =
    options.links ??
    ttls.slice(0, -1).map((ips, i): [number, string, string] => [i + 1, ips[0], ttls[i + 1][0]])
  return {
    target: TARGET,
    target_ip: TARGET,
    mode: 'icmp',
    max_hops: 30,
    trace_count: 3,
    destination_reached: false,
    vantage: 'control_plane',
    hops,
    links: links.map(([ttl, from, to]) => ({ ttl, from, to })),
    ...options.extra,
  }
}

describe('routing loops', () => {
  test('an address the route comes back to is a loop, every return counted', () => {
    const loop = trace([
      ['10.0.0.1'],
      ['192.0.2.1'],
      ['192.0.2.2'],
      ['192.0.2.1'],
      ['192.0.2.2'],
      ['192.0.2.1'],
    ])
    expect(routingLoops(loop)).toEqual([
      { ip: '192.0.2.1', ttls: [2, 4, 6] },
      { ip: '192.0.2.2', ttls: [3, 5] },
    ])
  })

  test('answering at two adjacent hops is not a loop', () => {
    expect(routingLoops(trace([['10.0.0.1'], ['192.0.2.1'], ['192.0.2.1'], [TARGET]]))).toEqual([])
  })

  test('one router at two distances on unequal equal-cost branches is not a loop', () => {
    // Flow 1: A B X Y. Flow 2: A C D E X. X sits at hop 3 on one and hop 5
    // on the other, and no observed link leads from the first to the second.
    const branches = trace(
      [
        ['10.0.0.1'],
        ['10.0.1.1', '10.0.2.1'],
        ['192.0.2.9', '10.0.2.2'],
        ['10.0.1.4', '10.0.2.3'],
        ['192.0.2.9'],
      ],
      {
        links: [
          [1, '10.0.0.1', '10.0.1.1'],
          [2, '10.0.1.1', '192.0.2.9'],
          [3, '192.0.2.9', '10.0.1.4'],
          [1, '10.0.0.1', '10.0.2.1'],
          [2, '10.0.2.1', '10.0.2.2'],
          [3, '10.0.2.2', '10.0.2.3'],
          [4, '10.0.2.3', '192.0.2.9'],
        ],
      },
    )
    expect(routingLoops(branches)).toEqual([])
  })

  test('a round stored without links counts a repeat only along a single file of hops', () => {
    const single = trace([['10.0.0.1'], ['192.0.2.1'], ['192.0.2.2'], ['192.0.2.1']], {
      links: [],
    })
    expect(routingLoops(single)).toEqual([{ ip: '192.0.2.1', ttls: [2, 4] }])
    const wide = trace([['10.0.0.1'], ['192.0.2.1'], ['192.0.2.2', '10.0.3.3'], ['192.0.2.1']], {
      links: [],
    })
    expect(routingLoops(wide)).toEqual([])
  })

  test('the graph names the looping address and the link that returns to it', () => {
    const loop = trace([['10.0.0.1'], ['192.0.2.1'], ['192.0.2.2'], ['192.0.2.1']])
    const graph = buildOverlay([{ vantage: 'control_plane', label: 'Control plane', path: loop }], {
      metric: 'min',
      groupNetworks: false,
    })
    const looping = graph.nodes.find((n) => n.ip === '192.0.2.1')
    expect(looping?.loops).toEqual([{ vantage: 'control_plane', ttls: [2, 4] }])
    const back = graph.edges.find((e) => e.loopBack)
    expect(back?.from).toBe('ip:192.0.2.2')
    expect(back?.to).toBe('ip:192.0.2.1')
    const findings = analyzeOverlay(graph, { lossRatio: 0.05, delayMs: 30 })
    expect(findings.loops.map((n) => n.ip)).toEqual(['192.0.2.1'])
  })
})

describe('inferred MPLS tunnels', () => {
  test('marks the link the engine inferred hidden routers inside', () => {
    const path = trace([['10.0.0.1'], ['192.0.2.1'], ['192.0.2.7'], [TARGET]], {
      extra: {
        destination_reached: true,
        inferred_mpls: [
          {
            ttl: 2,
            from: '192.0.2.1',
            to: '192.0.2.7',
            from_quoted_ttl: 2,
            to_quoted_ttl: 3,
            method: 'quoted_ttl',
          },
        ],
      },
    })
    const graph = buildOverlay([{ vantage: 'control_plane', label: 'Control plane', path }], {
      metric: 'min',
      groupNetworks: false,
    })
    const tunnel = graph.edges.find((e) => e.mplsTunnel)
    expect(tunnel).toMatchObject({
      from: 'ip:192.0.2.1',
      to: 'ip:192.0.2.7',
      mplsTunnel: { fromQuotedTTL: 2, toQuotedTTL: 3 },
    })
    expect(analyzeOverlay(graph, { lossRatio: 0.05, delayMs: 30 }).tunnels).toEqual([tunnel])
  })
})
