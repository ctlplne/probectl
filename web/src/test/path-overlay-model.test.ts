// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { HopNode, Path } from '../api/paths'
import {
  analyzeOverlay,
  assignNetworks,
  buildOverlay,
  sourceID,
  type OverlayGraph,
  type OverlaySource,
} from '../viz/pathOverlay'
import { fitColumnWidth, layoutOverlay } from '../viz/pathOverlayLayout'

// A route shaped like a real trace from India to a Wikipedia edge: TTLs 3,
// 10 and the tail beyond the target answer nothing, and the delay steps from
// about 16 ms to 65 ms between hops 8 and 9 (a long-haul link). Documentation
// addresses stand in for the real ones.
function hop(ip: string, rtt: number, extra: Partial<HopNode> = {}): HopNode {
  return {
    ip,
    sent: 3,
    received: 3,
    loss_ratio: 0,
    rtt_min_ms: rtt - 0.5,
    rtt_avg_ms: rtt,
    rtt_max_ms: rtt + 1,
    forwarding_loss_ratio: 0,
    ...extra,
  }
}

const TARGET = '203.0.113.224'

function route(
  hops: Array<[number, HopNode]>,
  options: { reached?: boolean; links?: Array<[number, string, string]> } = {},
): Path {
  const sorted = [...hops].sort((a, c) => a[0] - c[0])
  const adjacent: Array<[number, string, string]> = []
  for (let i = 0; i + 1 < sorted.length; i++) {
    if (sorted[i + 1][0] === sorted[i][0] + 1)
      adjacent.push([sorted[i][0], sorted[i][1].ip, sorted[i + 1][1].ip])
  }
  const links = options.links ?? adjacent
  return {
    target: 'www.wikipedia.org',
    target_ip: TARGET,
    mode: 'icmp',
    max_hops: 30,
    trace_count: 3,
    destination_reached: options.reached ?? true,
    vantage: 'control_plane',
    hops: sorted.map(([ttl, n]) => ({ ttl, nodes: [n] })),
    links: links.map(([ttl, from, to]) => ({ ttl, from, to })),
  }
}

const tata = { asn: 64500, name: 'TRANSIT-ONE' }
const edge = { asn: 64501, name: 'WIKIMEDIA-EDGE' }

// Like the real route, two hops inside the transit network answer from
// private addresses, which carry no network and break the run.
const wikipediaHops: Array<[number, HopNode]> = [
  [1, hop('192.168.1.1', 2.9)],
  [2, hop('198.51.100.1', 3.8, { network: { asn: 64496, name: 'ACCESS-ISP' } })],
  [4, hop('198.51.100.205', 4.5, { network: tata })],
  [5, hop('172.25.153.226', 15.5)],
  [6, hop('198.51.100.174', 17, { network: tata })],
  [7, hop('172.25.153.225', 18.9)],
  [8, hop('198.51.100.121', 15, { network: tata })],
  [9, hop('198.51.100.226', 64.6, { network: tata })],
  [11, hop('203.0.113.190', 64.5, { network: tata })],
  [12, hop('203.0.113.250', 65.2, { network: tata })],
  [13, hop('203.0.113.247', 64.3, { network: tata })],
  [14, hop('203.0.113.62', 64.8, { network: tata })],
  [15, hop('203.0.113.141', 64.7, { network: edge })],
  [16, hop(TARGET, 64.1, { network: edge })],
]

function source(vantage: string, label: string, path: Path): OverlaySource {
  return { vantage, label, path }
}

function laidOut(sources: OverlaySource[], groupNetworks = false): OverlayGraph {
  const graph = buildOverlay(sources, { metric: 'min', groupNetworks })
  layoutOverlay(graph, { colW: 80, rowH: 56, left: 120, right: 140, top: 40, bottom: 24 })
  return graph
}

function node(graph: OverlayGraph, id: string) {
  const found = graph.nodes.find((n) => n.id === id)
  if (!found) throw new Error(`no node ${id}`)
  return found
}

describe('path overlay model', () => {
  test('keeps a gappy real-shaped route one line, with silent stretches as counted gaps', () => {
    const graph = laidOut([source('control_plane', 'Control plane', route(wikipediaHops))])
    const gaps = graph.edges.filter((e) => e.kind === 'gap')
    expect(gaps.map((e) => [e.from, e.to, e.missingHops])).toEqual(
      expect.arrayContaining([
        ['ip:198.51.100.1', 'ip:198.51.100.205', 1],
        ['ip:198.51.100.226', 'ip:203.0.113.190', 1],
      ]),
    )
    expect(graph.edges.some((e) => e.kind === 'unreached')).toBe(false)
    const dst = node(graph, `dst:${TARGET}`)
    expect(dst.kind).toBe('destination')
    expect(dst.layer).toBe(Math.max(...graph.nodes.map((n) => n.layer)))
    expect(node(graph, sourceID('control_plane')).layer).toBe(0)
    expect(new Set(graph.nodes.map((n) => n.y)).size).toBe(1)
  })

  test('lays out a routing loop, where one router answers at two distances', () => {
    const loop = wikipediaHops.map(([ttl, n]): [number, HopNode] =>
      ttl === 7 ? [ttl, { ...n, ip: '198.51.100.205' }] : [ttl, n],
    )
    const graph = laidOut([source('control_plane', 'Control plane', route(loop))])
    expect(graph.nodes.filter((n) => n.ip === '198.51.100.205')).toHaveLength(1)
    for (const n of graph.nodes) expect(Number.isFinite(n.x) && Number.isFinite(n.y)).toBe(true)
    expect(node(graph, `dst:${TARGET}`).layer).toBe(Math.max(...graph.nodes.map((n) => n.layer)))
  })

  test('estimates the delay a link adds from the fastest vantage, so the long-haul jump stands out', () => {
    const graph = laidOut([source('control_plane', 'Control plane', route(wikipediaHops))])
    const jump = graph.edges.find(
      (e) => e.from === 'ip:198.51.100.121' && e.to === 'ip:198.51.100.226',
    )
    expect(jump?.delayMs).toBeCloseTo(49.6, 1)
    const findings = analyzeOverlay(graph, { lossRatio: 0.05, delayMs: 30 })
    expect(findings.biggestJump?.id).toBe(jump?.id)
    expect(findings.lossOrigin).toBeUndefined()
  })

  test('merges hops two vantages share and keeps each vantage as its own source', () => {
    const agentHops: Array<[number, HopNode]> = [
      [1, hop('10.20.0.1', 1.1)],
      [2, hop('203.0.113.9', 6, { network: { asn: 64510, name: 'OTHER-ISP' } })],
      [3, hop('198.51.100.226', 58, { network: tata })],
      [4, hop('203.0.113.190', 59, { network: tata })],
      [5, hop('203.0.113.250', 60, { network: tata })],
      [6, hop('203.0.113.247', 60, { network: tata })],
      [7, hop('203.0.113.62', 61, { network: edge })],
      [8, hop('203.0.113.141', 61, { network: edge })],
      [9, hop(TARGET, 61, { network: edge })],
    ]
    const graph = laidOut([
      source('control_plane', 'Control plane', route(wikipediaHops)),
      source('agent:a1', 'Agent edge-1', route(agentHops)),
    ])
    expect(graph.nodes.filter((n) => n.kind === 'source')).toHaveLength(2)
    expect(node(graph, 'ip:203.0.113.62').vantages.sort()).toEqual(['agent:a1', 'control_plane'])
    expect(node(graph, `dst:${TARGET}`).vantages).toHaveLength(2)
    // The shared edge is one edge carried by both vantages.
    const shared = graph.edges.find(
      (e) => e.from === 'ip:203.0.113.62' && e.to === 'ip:203.0.113.141',
    )
    expect(shared?.vantages.sort()).toEqual(['agent:a1', 'control_plane'])
    for (const n of graph.nodes) {
      expect(Number.isFinite(n.x) && Number.isFinite(n.y)).toBe(true)
    }
  })

  test('draws a trace that stopped short as an unreached edge to the target', () => {
    const short = wikipediaHops.filter(([ttl]) => ttl <= 9)
    const graph = laidOut([
      source('control_plane', 'Control plane', route(short, { reached: false })),
    ])
    const unreached = graph.edges.filter((e) => e.kind === 'unreached')
    expect(unreached.map((e) => [e.from, e.to])).toEqual([['ip:198.51.100.226', `dst:${TARGET}`]])
    expect(analyzeOverlay(graph, { lossRatio: 0.05, delayMs: 30 }).unreached).toEqual([
      'control_plane',
    ])
  })

  test('counts only loss that carries on, weighted by the probes each vantage sent', () => {
    const lossy = wikipediaHops.map(([ttl, n]): [number, HopNode] =>
      ttl >= 9
        ? [ttl, { ...n, forwarding_loss_ratio: 0.2 }]
        : [ttl, { ...n, received: 1, loss_ratio: 0.67 }],
    )
    const graph = laidOut([source('control_plane', 'Control plane', route(lossy))])
    // Rate-limited routers before hop 9 answer 1 of 3 but lose nothing downstream.
    expect(node(graph, 'ip:198.51.100.174').forwardingLoss).toBe(0)
    const findings = analyzeOverlay(graph, { lossRatio: 0.05, delayMs: 999 })
    expect(findings.lossOrigin?.id).toBe('ip:198.51.100.226')
  })

  test('collapses a run of hops in one network, and an expanded network stays open', () => {
    const grouped = buildOverlay([source('control_plane', 'Control plane', route(wikipediaHops))], {
      metric: 'min',
      groupNetworks: true,
    })
    const groups = grouped.nodes.filter((n) => n.kind === 'group')
    // Hops 8-14 are one stretch of the transit network (the silent TTL 10
    // sits inside it); hop 4 and hop 6 are cut off by private hops between.
    // The target itself is never folded into a group.
    expect(groups.map((g) => [g.networkKey, g.members?.length]).sort()).toEqual([['AS64500', 6]])
    const open = buildOverlay([source('control_plane', 'Control plane', route(wikipediaHops))], {
      metric: 'min',
      groupNetworks: true,
      expanded: new Set(['AS64500']),
    })
    expect(open.nodes.some((n) => n.kind === 'group' && n.networkKey === 'AS64500')).toBe(false)
  })

  test('gives networks colour slots in the order they appear, folding the fifth into Other', () => {
    const many = wikipediaHops.map(([ttl, n]): [number, HopNode] => [
      ttl,
      { ...n, network: ttl <= 6 ? { asn: 65000 + ttl, name: `NET-${ttl}` } : n.network },
    ])
    const graph = laidOut([source('control_plane', 'Control plane', route(many))])
    const networks = assignNetworks(graph.nodes)
    expect(networks.slice(0, 5).map((n) => [n.key, n.slot])).toEqual([
      ['AS65001', 1],
      ['AS65002', 2],
      ['AS65004', 3],
      ['AS65005', 4],
      ['AS65006', 0],
    ])
  })

  test('fits columns to the space it has, within readable bounds', () => {
    expect(fitColumnWidth(15, 900, 120, 140)).toBeCloseTo(45.7, 1)
    expect(fitColumnWidth(40, 900, 120, 140)).toBe(44)
    expect(fitColumnWidth(3, 900, 120, 140)).toBe(140)
  })
})

describe('network names', () => {
  test('shows the organisation, not the registry handle or a repeated AS number', async () => {
    const { networkName } = await import('../viz/pathOverlay')
    expect(networkName({ asn: 6453, name: 'AS6453 - TATA COMMUNICATIONS (AMERICA) INC, US' })).toBe(
      'AS6453 TATA COMMUNICATIONS (AMERICA) INC',
    )
    expect(networkName({ asn: 14907, name: 'WIKIMEDIA - Wikimedia Foundation Inc., US' })).toBe(
      'AS14907 Wikimedia Foundation Inc.',
    )
    expect(networkName({ asn: 6453, name: 'AS6453' })).toBe('AS6453')
    expect(
      networkName({
        asn: 55577,
        name: 'CABLELITE-AS-AP - Atria Convergence Technologies Ltd.,, IN',
      }),
    ).toBe('AS55577 Atria Convergence Technologies Ltd.')
    expect(networkName({ asn: 64500, name: 'TRANSIT-EXAMPLE' })).toBe('AS64500 TRANSIT-EXAMPLE')
    expect(networkName({ ixp: 'Example-IX' })).toBe('Example-IX')
  })
})

describe('orphan responders', () => {
  test('a responder no flow links into is joined to the hops before it, never left floating', () => {
    // TTL 3's second branch answered only on a flow whose TTL 2 was silent,
    // and every TTL-2 responder links elsewhere.
    const path: Path = {
      target: 'example.net',
      target_ip: TARGET,
      mode: 'icmp',
      max_hops: 30,
      trace_count: 3,
      destination_reached: true,
      vantage: 'control_plane',
      hops: [
        { ttl: 1, nodes: [hop('10.0.0.1', 1)] },
        { ttl: 2, nodes: [hop('198.51.100.2', 4)] },
        { ttl: 3, nodes: [hop('198.51.100.3', 6), hop('198.51.100.33', 7)] },
        { ttl: 4, nodes: [hop(TARGET, 9)] },
      ],
      links: [
        { ttl: 1, from: '10.0.0.1', to: '198.51.100.2' },
        { ttl: 2, from: '198.51.100.2', to: '198.51.100.3' },
        { ttl: 3, from: '198.51.100.3', to: TARGET },
        { ttl: 3, from: '198.51.100.33', to: TARGET },
      ],
    }
    const graph = buildOverlay([source('control_plane', 'Control plane', path)], {
      metric: 'min',
      groupNetworks: false,
    })
    layoutOverlay(graph, { colW: 80, rowH: 56, left: 120, right: 140, top: 40, bottom: 24 })
    const orphan = graph.edges.filter((e) => e.to === 'ip:198.51.100.33')
    expect(orphan.map((e) => [e.from, e.kind, e.missingHops])).toEqual([
      ['ip:198.51.100.2', 'gap', undefined],
    ])
    expect(node(graph, 'ip:198.51.100.33').layer).toBe(node(graph, 'ip:198.51.100.3').layer)
  })
})
