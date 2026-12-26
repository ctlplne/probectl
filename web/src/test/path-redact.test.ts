// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { HopNode, PathOverlayItem } from '../api/paths'
import { tracerouteText } from '../viz/pathOverlay'
import { isPrivateAddress, redactForSharing, sharedTarget } from '../viz/pathRedact'

describe('private address space', () => {
  test.each([
    ['10.0.0.1', true],
    ['172.16.0.1', true],
    ['172.31.255.254', true],
    ['172.15.0.1', false],
    ['172.32.0.1', false],
    ['192.168.1.1', true],
    ['100.64.0.1', true],
    ['100.127.255.1', true],
    ['100.63.0.1', false],
    ['100.128.0.1', false],
    ['127.0.0.1', true],
    ['169.254.10.1', true],
    ['0.0.0.1', true],
    ['192.0.2.9', false],
    ['1.1.1.1', false],
    ['256.1.1.1', false],
    ['::1', true],
    ['fd12:3456::1', true],
    ['fc00::1', true],
    ['fe80::1', true],
    ['FE80::1', true],
    ['febf::1', true],
    ['fec0::1', false],
    ['2001:db8::1', false],
    ['::ffff:10.1.2.3', true],
    ['::ffff:8.8.8.8', false],
    ['api.example.com', false],
  ])('%s is private: %s', (ip, want) => {
    expect(isPrivateAddress(ip)).toBe(want)
  })
})

function hop(ip: string, extra: Partial<HopNode> = {}): HopNode {
  return {
    ip,
    sent: 3,
    received: 3,
    loss_ratio: 0,
    rtt_min_ms: 1,
    rtt_avg_ms: 2,
    rtt_max_ms: 3,
    ...extra,
  }
}

const AGENT = 'agent:0961176d-13bf-4dc4-9be7-5468c4882b5a'
const AGENT_ID = '0961176d-13bf-4dc4-9be7-5468c4882b5a'

function item(
  vantage: string,
  nodes: HopNode[],
  extra: Partial<PathOverlayItem> = {},
): PathOverlayItem {
  return {
    vantage,
    label: vantage === 'control_plane' ? 'Control plane' : 'nyc-branch-7',
    round_id: `real-round-${vantage}`,
    observed_at: '2026-12-20T08:50:00Z',
    ...extra,
    path: {
      target: '1.1.1.1',
      target_ip: '1.1.1.1',
      mode: 'icmp',
      max_hops: 30,
      trace_count: 3,
      destination_reached: true,
      vantage: vantage as PathOverlayItem['path']['vantage'],
      hops: nodes.map((node, i) => ({ ttl: i + 1, nodes: [node] })),
      links: nodes.slice(0, -1).map((n, i) => ({ ttl: i + 1, from: n.ip, to: nodes[i + 1].ip })),
    },
  }
}

describe('preparing rounds for outside the organisation', () => {
  const controlPlane = item('control_plane', [
    hop('10.0.0.1', { hostname: 'core-sw1.corp.internal', quoted_source: '10.0.0.9' }),
    hop('100.64.3.1', { quoted_source: '198.51.100.4' }),
    hop('192.0.2.9', { hostname: 'ae1.isp.example' }),
    hop('1.1.1.1'),
  ])
  controlPlane.path.inferred_mpls = [
    {
      ttl: 1,
      from: '10.0.0.1',
      to: '100.64.3.1',
      from_quoted_ttl: 2,
      to_quoted_ttl: 3,
      method: 'quoted_ttl',
    },
  ]
  controlPlane.path.mtu = { bytes: 1400, reached: true, drops: [{ ip: '100.64.3.1', mtu: 1400 }] }
  const agent = item(
    AGENT,
    [hop('192.168.7.1', { hostname: 'gw.home.lan' }), hop('10.0.0.1'), hop('1.1.1.1')],
    {
      agent_id: AGENT_ID,
      agent_name: 'nyc-branch-7',
      peer_agent_name: 'dc-east-2',
      peer_agent_id: 'f00',
    },
  )
  const { items, addresses } = redactForSharing([controlPlane, agent])

  test('every private address becomes one placeholder, numbered as the routes meet them', () => {
    expect(Object.fromEntries(addresses)).toEqual({
      '10.0.0.1': 'private-1',
      '100.64.3.1': 'private-2',
      '192.168.7.1': 'private-3',
      '10.0.0.9': 'private-4',
    })
    const [cp, ag] = items
    expect(cp.path.hops.map((h) => h.nodes[0].ip)).toEqual([
      'private-1',
      'private-2',
      '192.0.2.9',
      '1.1.1.1',
    ])
    expect(ag.path.hops.map((h) => h.nodes[0].ip)).toEqual(['private-3', 'private-1', '1.1.1.1'])
    expect(cp.path.links.map((l) => [l.from, l.to])).toEqual([
      ['private-1', 'private-2'],
      ['private-2', '192.0.2.9'],
      ['192.0.2.9', '1.1.1.1'],
    ])
    expect(cp.path.inferred_mpls?.[0]).toMatchObject({ from: 'private-1', to: 'private-2' })
    expect(cp.path.mtu?.drops).toEqual([{ ip: 'private-2', mtu: 1400 }])
    expect(cp.path.hops[0].nodes[0].quoted_source).toBe('private-4')
    // A public source a router quoted stays: a provider may need it.
    expect(cp.path.hops[1].nodes[0].quoted_source).toBe('198.51.100.4')
  })

  test('a private hop loses its name; a public hop, its network and measurements stay', () => {
    const [cp, ag] = items
    expect(cp.path.hops[0].nodes[0].hostname).toBeUndefined()
    expect(ag.path.hops[0].nodes[0].hostname).toBeUndefined()
    expect(cp.path.hops[2].nodes[0]).toEqual(hop('192.0.2.9', { hostname: 'ae1.isp.example' }))
  })

  test('agents become Vantage 1, 2 and lose their IDs and names', () => {
    const [cp, ag] = items
    expect(cp).toMatchObject({ vantage: 'control_plane', label: 'Control plane' })
    expect(ag.vantage).toBe('agent:vantage-1')
    expect(ag.path.vantage).toBe('agent:vantage-1')
    expect(ag.label).toBe('Vantage 1')
    expect(ag.agent_name).toBeUndefined()
    expect(ag.agent_id).toBeUndefined()
    expect(ag.peer_agent_id).toBeUndefined()
    // Its far agent is no vantage here, so it is not named either.
    expect(ag.peer_agent_name).toBe('(name hidden)')
    expect(ag.round_id).toBe('round-2')
  })

  test('nothing the organisation would keep to itself is left anywhere in the rounds', () => {
    const shared = JSON.stringify(items)
    for (const secret of [
      '10.0.0.1',
      '100.64.3.1',
      '192.168.7.1',
      '10.0.0.9',
      'core-sw1',
      'gw.home.lan',
      'nyc-branch-7',
      'dc-east-2',
      AGENT_ID,
      'real-round',
    ])
      expect(shared).not.toContain(secret)
  })

  test('a test between two agents is told by names, inside, and by numbers, outside', () => {
    const B = '9c9eed23-64f5-4f80-94af-1c0565a3490c'
    const there = item(AGENT, [hop('10.22.0.10')], {
      agent_id: AGENT_ID,
      agent_name: 'probe-a',
      peer_agent_id: B,
      peer_agent_name: 'probe-b',
      direction: 'forward',
    })
    const back = item(`agent:${B}`, [hop('10.21.0.10')], {
      agent_id: B,
      agent_name: 'probe-b',
      peer_agent_id: AGENT_ID,
      peer_agent_name: 'probe-a',
      direction: 'reverse',
    })
    // The target of such a test is the ID of the far agent, and on the way back that of the wrong one.
    there.path.target = B
    back.path.target = B
    expect(tracerouteText(there)).toMatch(/^probe-a → probe-b \(/)
    expect(tracerouteText(back)).toMatch(/^probe-b → probe-a \(/)
    const outside = redactForSharing([there, back]).items
    expect(outside.map(tracerouteText).join()).toMatch(
      /^Vantage 1 → Vantage 2 \([^]*Vantage 2 → Vantage 1 \(/,
    )
    expect(sharedTarget(outside)).toBe('Vantage 2')
    expect(JSON.stringify(outside)).not.toContain(B)
  })

  test("a shared title names the shared round's target, never the page's label", () => {
    const privateTarget = item('control_plane', [hop('10.9.9.9')])
    privateTarget.path.target = '10.9.9.9'
    privateTarget.path.target_ip = '10.9.9.9'
    expect(sharedTarget(redactForSharing([privateTarget]).items)).toBe('private-1')
    expect(sharedTarget(items)).toBe('1.1.1.1')
    expect(sharedTarget([])).toBe('the target')
  })
})
