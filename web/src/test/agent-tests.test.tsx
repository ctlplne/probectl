// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { Hop } from '../api/paths'
import { eachWay } from '../viz/pathOverlay'
import { agentTestParams, agentTestProblem } from '../routes/agentTests'

// The fixture catalog's agent test: branch-1 probes agent-1 and agent-1 probes
// back. Out of the branch the route crosses TRANSIT-EXAMPLE; back it crosses
// TRANSIT-B-EXAMPLE.
const AGENT_TEST = '10000000-0000-4000-8000-000000000003'
const AGENT_1 = '20000000-0000-4000-8000-000000000001'
const BRANCH_1 = '20000000-0000-4000-8000-000000000002'

function capturePosts() {
  const posts: unknown[] = []
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) === '/v1/tests' && init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>
      posts.push(body)
      return jsonResponse(
        { ...body, id: 'new-agent-test', tenant_id: 't', created_at: '', updated_at: '' },
        201,
      )
    }
    return base(input, init)
  })
  return posts
}

describe('agent-to-agent tests', () => {
  test('are created by choosing agents, not typing an address', async () => {
    const user = userEvent.setup()
    const posts = capturePosts()
    renderApp('/targets', { me: { permissions: ['test.read', 'test.write', 'agent.read'] } })
    await user.click(await screen.findByRole('button', { name: /new test/i }))
    const dialog = await screen.findByRole('dialog', { name: /create test/i })
    await user.type(within(dialog).getByLabelText('Name'), 'branch-to-dc')
    expect(within(dialog).queryByRole('option', { name: 'a2a' })).not.toBeInTheDocument()
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'agent')
    expect(within(dialog).queryByLabelText('Target')).not.toBeInTheDocument()

    const create = within(dialog).getByRole('button', { name: /^create$/i })
    expect(create).toBeDisabled()
    // Each agent shows the address it advertised for its peers to probe.
    await user.selectOptions(
      await within(dialog).findByLabelText('Target agent'),
      within(dialog).getByRole('option', { name: 'agent-1 (203.0.113.20)' }),
    )
    // Of two agents, the other one probes: there is no box to tick, and none to untick by mistake.
    expect(within(dialog).getByText(/^The probes come from/)).toHaveTextContent(
      'The probes come from branch-1 (198.51.100.10), your only other agent.',
    )
    expect(within(dialog).queryByRole('group', { name: 'Probe from' })).toBeNull()
    await user.selectOptions(within(dialog).getByLabelText('Direction'), 'both')
    expect(create).toBeEnabled()
    await user.click(create)

    await vi.waitFor(() => expect(posts).toHaveLength(1))
    expect(posts[0]).toMatchObject({
      name: 'branch-to-dc',
      type: 'agent',
      target: AGENT_1,
      params: { source_agents: BRANCH_1, direction: 'both' },
    })
  })

  test('with several other agents, each has a box of its own', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    const agent = (id: string, name: string) => ({
      id,
      name,
      hostname: name,
      status: 'online',
      advertise_address: `198.51.100.${id.length}`,
      capabilities: ['icmp'],
    })
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      pathOf(input) === '/v1/agents'
        ? jsonResponse({ items: [agent('a', 'hq'), agent('ab', 'branch'), agent('abc', 'depot')] })
        : base(input, init),
    )
    renderApp('/targets', { me: { permissions: ['test.read', 'test.write', 'agent.read'] } })
    await user.click(await screen.findByRole('button', { name: /new test/i }))
    const dialog = await screen.findByRole('dialog', { name: /create test/i })
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'agent')
    await user.selectOptions(await within(dialog).findByLabelText('Target agent'), 'a')
    const from = within(dialog).getByRole('group', { name: 'Probe from' })
    expect(within(from).queryByLabelText(/^hq/)).toBeNull()
    expect(within(from).getByLabelText(/^branch/)).not.toBeChecked()
    await user.click(within(from).getByLabelText(/^depot/))
    expect(within(dialog).getByRole('button', { name: /^create$/i })).toBeEnabled()
  })

  test('say what is missing before they can be saved', () => {
    const ok = { target: AGENT_1, sources: [BRANCH_1], direction: 'both' as const }
    expect(agentTestProblem(ok)).toBe('')
    expect(agentTestProblem({ ...ok, target: '' })).toMatch(/agent at the far end/)
    expect(agentTestProblem({ ...ok, sources: [] })).toMatch(/at least one agent/)
    expect(agentTestProblem({ ...ok, sources: [BRANCH_1, 'other'] })).toMatch(/exactly one/)
    expect(
      agentTestProblem({
        ...ok,
        direction: 'one_way',
        sources: Array.from({ length: 21 }, (_, i) => `a${i}`),
      }),
    ).toMatch(/at most 20/)
    expect(agentTestParams({ ...ok, sources: ['b', 'a'] })).toEqual({
      source_agents: 'a,b',
      direction: 'both',
    })
  })

  test('name their agents in the tests list', async () => {
    renderApp('/targets', { me: { permissions: ['test.read', 'agent.read'] } })
    const table = await screen.findByRole('table', { name: 'Synthetic tests' })
    expect(
      await within(table).findByText('between branch-1 and agent-1, both ways'),
    ).toBeInTheDocument()
  })

  test('name the agent they probe in the coverage matrix, not its ID', async () => {
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await base(input, init)
      if (pathOf(input) !== '/v1/coverage/vantages') return res
      const matrix = (await res.json()) as { items: Record<string, unknown>[] }
      const row = { ...matrix.items[0], test_id: AGENT_TEST, test_name: 'branch-to-dc' }
      return jsonResponse({
        ...matrix,
        items: [{ ...row, probe_family: 'agent', target: AGENT_1 }],
      })
    })
    renderApp('/targets', { me: { permissions: ['test.read', 'agent.read'] } })
    const table = await screen.findByRole('table', { name: 'Places and the tests that they run' })
    expect(await within(table).findByText('agent-1')).toBeInTheDocument()
    expect(within(table).queryByText(AGENT_1)).not.toBeInTheDocument()
  })

  test('draw each direction and compare the routes', async () => {
    const user = userEvent.setup()
    renderApp(`/path?ctx_filter=${encodeURIComponent(`path_test:${AGENT_TEST}`)}`)
    expect(
      await screen.findByRole('heading', {
        name: 'Paths between agent branch-1 and agent agent-1',
      }),
    ).toBeInTheDocument()
    // No control-plane trace for an agent test, so no discovery button.
    expect(screen.queryByRole('button', { name: /discover path/i })).not.toBeInTheDocument()

    const graph = await screen.findByRole('group', { name: /from 2 vantages/i })
    expect(
      within(graph).getByRole('button', { name: /Agent agent-1.*\(destination\)/ }),
    ).toBeInTheDocument()
    expect(
      within(graph).getByRole('button', { name: /Agent branch-1.*\(destination\)/ }),
    ).toBeInTheDocument()

    const eachWayRegion = screen.getByRole('region', { name: 'Each way' })
    expect(eachWayRegion).toHaveTextContent('branch-1 → agent-1: 5 hops')
    expect(eachWayRegion).toHaveTextContent('agent-1 → branch-1: 6 hops')
    expect(eachWayRegion).toHaveTextContent('routing differs each way')

    const direction = screen.getByLabelText('Direction')
    expect(within(direction).getByRole('option', { name: 'Both directions' })).toBeInTheDocument()
    await user.selectOptions(direction, `agent:${AGENT_1}`)
    const reverse = await screen.findByRole('group', { name: /from 1 vantage\b/i })
    expect(
      within(reverse).getByRole('button', { name: /Agent branch-1.*\(destination\)/ }),
    ).toBeInTheDocument()
    expect(
      within(reverse).queryByRole('button', { name: /Agent agent-1.*\(destination\)/ }),
    ).not.toBeInTheDocument()
  })
})

describe('eachWay', () => {
  const hop = (ttl: number, ip: string, asn?: number): Hop => ({
    ttl,
    nodes: [
      {
        ip,
        sent: 3,
        received: 3,
        loss_ratio: 0,
        rtt_min_ms: 1,
        rtt_avg_ms: 1,
        rtt_max_ms: 1,
        ...(asn ? { network: { asn, name: `NET-${asn}` } } : {}),
      },
    ],
  })
  const way = (direction: 'forward' | 'reverse', hops: Hop[]) => ({
    direction,
    path: {
      target: 'x',
      target_ip: 'x',
      mode: 'icmp',
      max_hops: 30,
      trace_count: 3,
      vantage: 'agent:x' as const,
      hops,
      links: [],
      destination_reached: true,
    },
  })

  test('calls a route that mirrors itself symmetric', () => {
    const ways = eachWay([
      way('forward', [hop(1, '10.0.0.1'), hop(2, '192.0.2.1', 1), hop(3, '198.51.100.1', 2)]),
      way('reverse', [hop(1, '10.1.0.1'), hop(2, '198.51.100.2', 2), hop(3, '192.0.2.2', 1)]),
    ])
    expect(ways?.symmetric).toBe(true)
    expect(ways?.forward.networks.map((n) => n.key)).toEqual(['AS1', 'AS2'])
  })

  test('calls a different route back asymmetric, and leaves private-only routes undecided', () => {
    expect(
      eachWay([
        way('forward', [hop(1, '192.0.2.1', 1), hop(2, '198.51.100.1', 2)]),
        way('reverse', [hop(1, '198.51.100.2', 2), hop(2, '203.0.113.9', 3)]),
      ])?.symmetric,
    ).toBe(false)
    const private_ = eachWay([
      way('forward', [hop(1, '10.0.0.1'), hop(2, '10.0.1.1')]),
      way('reverse', [hop(1, '10.1.0.1')]),
    ])
    expect(private_?.symmetric).toBeUndefined()
    expect(private_?.forward.hops).toBe(2)
    expect(eachWay([way('forward', [hop(1, '10.0.0.1')])])).toBeUndefined()
  })
})

describe('agent tests in the list', () => {
  test('offer no on-demand run, which the control plane refuses', async () => {
    const user = userEvent.setup()
    renderApp('/targets', {
      me: { permissions: ['test.read', 'test.write', 'agent.read', 'metrics.read'] },
    })
    const table = await screen.findByRole('table', { name: 'Synthetic tests' })
    // The same operator can run an ordinary test on demand...
    await user.click(await within(table).findByRole('button', { name: 'Actions for edge-dns' }))
    expect(screen.getByRole('menuitem', { name: /run edge-dns now/i })).toBeInTheDocument()
    await user.keyboard('{Escape}')
    // ...but not an agent test.
    await user.click(within(table).getByRole('button', { name: 'Actions for branch-to-dc' }))
    expect(
      screen.queryByRole('menuitem', { name: /run branch-to-dc now/i }),
    ).not.toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: /results for branch-to-dc/i })).toBeInTheDocument()
  })
})
