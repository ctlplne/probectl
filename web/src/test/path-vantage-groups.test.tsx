// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { HopNode, Path } from '../api/paths'
import { buildOverlay, sourceID, type OverlaySource } from '../viz/pathOverlay'

const TARGET = '203.0.113.9'
const AGENT_A = '0961176d-13bf-4dc4-9be7-5468c4882b5a'
const AGENT_B = '0961176d-13bf-4dc4-9be7-5468c4882b5b'

function hop(ip: string, asn?: number, country?: string): HopNode {
  return {
    ip,
    sent: 3,
    received: 3,
    loss_ratio: 0,
    rtt_min_ms: 5,
    rtt_avg_ms: 5,
    rtt_max_ms: 5,
    ...(asn ? { network: { asn, name: `NET-${asn}`, ...(country ? { country } : {}) } } : {}),
  }
}

function route(nodes: HopNode[]): Path {
  const all = [...nodes, hop(TARGET, 64511, 'US')]
  return {
    target: TARGET,
    target_ip: TARGET,
    mode: 'icmp',
    max_hops: 30,
    trace_count: 3,
    destination_reached: true,
    vantage: 'control_plane',
    hops: all.map((node, i) => ({ ttl: i + 1, nodes: [node] })),
    links: all.slice(0, -1).map((node, i) => ({ ttl: i + 1, from: node.ip, to: all[i + 1].ip })),
  }
}

// The control plane starts in AS64500 (US); two agents start in AS64501 (NL).
const controlPlane = route([hop('10.0.0.1'), hop('192.0.2.1', 64500, 'US')])
const agentA = route([
  hop('10.1.0.1'),
  hop('198.51.100.1', 64501, 'NL'),
  hop('192.0.2.1', 64500, 'US'),
])
const agentB = route([
  hop('10.2.0.1'),
  hop('198.51.100.2', 64501, 'NL'),
  hop('192.0.2.1', 64500, 'US'),
])

const sources: OverlaySource[] = [
  { vantage: 'control_plane', label: 'Control plane', path: controlPlane },
  { vantage: `agent:${AGENT_A}`, label: 'edge-a', path: agentA },
  { vantage: `agent:${AGENT_B}`, label: 'edge-b', path: agentB },
]

describe('grouping vantages', () => {
  test('vantages that start in the same network become one source', () => {
    const graph = buildOverlay(sources, {
      metric: 'min',
      groupNetworks: false,
      groupVantages: 'network',
    })
    const starts = graph.nodes.filter((n) => n.kind === 'source')
    expect(starts.map((n) => n.id).sort()).toEqual(
      [sourceID('control_plane'), 'srcgrp:AS64501'].sort(),
    )
    const group = starts.find((n) => n.id === 'srcgrp:AS64501')
    expect(group).toMatchObject({ label: '2 vantages', sharedBy: 'AS64501 NET-64501' })
    expect(group?.vantages).toEqual([`agent:${AGENT_A}`, `agent:${AGENT_B}`])
    // Its links lead to each agent's own first hop.
    expect(
      graph.edges
        .filter((e) => e.from === 'srcgrp:AS64501')
        .map((e) => e.to)
        .sort(),
    ).toEqual(['ip:10.1.0.1', 'ip:10.2.0.1'])
  })

  test('by country, and a vantage alone in its place stays on its own', () => {
    const graph = buildOverlay(sources, {
      metric: 'min',
      groupNetworks: false,
      groupVantages: 'country',
    })
    const starts = graph.nodes.filter((n) => n.kind === 'source')
    expect(starts.find((n) => n.id === 'srcgrp:NL')?.vantages).toHaveLength(2)
    expect(starts.some((n) => n.id === sourceID('control_plane'))).toBe(true)
  })

  test('the page groups them, keeps it in the link and lists them in the details', async () => {
    const user = userEvent.setup()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(window.navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [
              {
                id: 't1',
                name: 'shop',
                type: 'icmp',
                target: TARGET,
                interval_seconds: 60,
                enabled: true,
              },
            ],
          })
        if (p === '/v1/tests/t1/path') return jsonResponse(controlPlane)
        if (p === '/v1/tests/t1/path/history') return jsonResponse({ items: [] })
        if (p === '/v1/tests/t1/path/overlay')
          return jsonResponse({
            test_id: 't1',
            target: TARGET,
            truncated: false,
            items: sources.map((s) => ({
              vantage: s.vantage,
              label: s.label,
              ...(s.vantage.startsWith('agent:')
                ? { agent_id: s.vantage.slice(6), agent_name: s.label }
                : {}),
              round_id: `r-${s.label}`,
              observed_at: '2026-06-04T12:00:00Z',
              path: s.path,
            })),
          })
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    const graph = await screen.findByRole('group', { name: /from 3 vantages/i })
    const controls = within(screen.getByRole('group', { name: 'Path view controls' }))
    await user.selectOptions(controls.getByLabelText('Vantages'), 'network')
    const group = await within(graph).findByRole('button', {
      name: /^2 vantages starting in AS64501 NET-64501: Agent edge-a, Agent edge-b$/,
    })
    await user.click(group)
    const details = screen.getByRole('region', { name: /selected hop/i })
    expect(within(details).getByText('2 vantages in AS64501 NET-64501')).toBeInTheDocument()
    expect(within(details).getByText('Agent edge-a, Agent edge-b')).toBeInTheDocument()
    expect(within(details).queryByRole('button', { name: "Open this vantage's rounds" })).toBeNull()

    await user.click(controls.getByRole('button', { name: 'Copy link' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledOnce())
    expect(new URL(String(writeText.mock.calls[0][0])).searchParams.get('path_vgroup')).toBe(
      'network',
    )
  })
})
