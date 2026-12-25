// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import axe from 'axe-core'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { TopologyResponse, WhatIfImpact } from '../api/topology'
import { pivotHref } from '../routes/pivotContext'

/** S43 surface (PR1): the topology graph + what-if simulation. */

function diamond(): TopologyResponse {
  return {
    topology_running: true,
    at: '2026-06-04T12:00:00Z',
    nodes: [
      { id: 'agent:probe-1', kind: 'agent', label: 'probe-1', site: 'edge', tags: ['synthetic'] },
      { id: 'hop:10.0.0.1', kind: 'hop', label: '10.0.0.1', site: 'edge', tags: ['path'] },
      { id: 'hop:10.0.0.2', kind: 'hop', label: '10.0.0.2', site: 'edge', tags: ['path'] },
      { id: 'hop:10.0.0.3', kind: 'hop', label: '10.0.0.3', site: 'edge', tags: ['path'] },
      { id: 'host:203.0.113.10', kind: 'host', label: 'web', site: 'core', tags: ['frontend'] },
      { id: 'service:api', kind: 'service', label: 'api', site: 'core', tags: ['api', 'prod'] },
      { id: 'service:db', kind: 'service', label: 'db', site: 'core', tags: ['db', 'prod'] },
    ],
    edges: [
      { from: 'agent:probe-1', to: 'hop:10.0.0.1', kind: 'path' },
      { from: 'hop:10.0.0.1', to: 'hop:10.0.0.2', kind: 'path' },
      { from: 'hop:10.0.0.1', to: 'hop:10.0.0.3', kind: 'path' },
      { from: 'hop:10.0.0.2', to: 'host:203.0.113.10', kind: 'path' },
      { from: 'hop:10.0.0.3', to: 'host:203.0.113.10', kind: 'path' },
      { from: 'service:api', to: 'service:db', kind: 'flow' },
    ],
    coverage: {
      path_edges: 5,
      flow_edges: 1,
      routing_edges: 0,
      device_edges: 0,
      notes: ['no routing-plane (BGP) edges — prefix impact may be incomplete'],
    },
  }
}

function impactFixture(): WhatIfImpact {
  return {
    target: 'hop:10.0.0.2',
    target_kind: 'hop',
    at: '2026-06-04T12:00:00Z',
    broken_paths: [],
    rerouted_paths: [
      {
        from: 'agent:probe-1',
        to: 'host:203.0.113.10',
        status: 'rerouted',
        route: ['agent:probe-1', 'hop:10.0.0.1', 'hop:10.0.0.2', 'host:203.0.113.10'],
        alt_route: [
          'agent:probe-1',
          'hop:10.0.0.1',
          'hop:10.0.0.3',
          'hop:203.0.113.10', // the target's own answer
          'host:203.0.113.10',
        ],
      },
    ],
    impacted_tests: [
      {
        agent_id: 'agent:probe-1',
        target: 'host:203.0.113.10',
        status: 'rerouted',
      },
    ],
    impacted_services: ['service:api'],
    impacted_prefixes: [],
    disconnected: [],
    impacted_slos: [],
    coverage: {
      path_edges: 5,
      flow_edges: 1,
      routing_edges: 0,
      device_edges: 0,
      notes: ['slo impact not wired (S45) — paths/services only'],
    },
    confidence: {
      level: 'medium',
      score: 40,
      basis: '2 of 5 impact evidence sources wired (path, flow, routing, device, SLO)',
    },
  }
}

function stub(impact = impactFixture()) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    if (url.includes('/v1/topology/whatif') && init?.method === 'POST') {
      return jsonResponse(impact)
    }
    if (url.includes('/v1/topology')) return jsonResponse(diamond())
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

/** Answers every request with the graph, except the page's own list of saved views. */
function graphOnly(graph: unknown) {
  return vi.fn(async (input: RequestInfo | URL) =>
    String(input instanceof Request ? input.url : input).includes('/inventory/views')
      ? jsonResponse({ items: [] })
      : jsonResponse(graph),
  )
}

describe('topology + what-if (S43)', () => {
  test('cloud inventory is optional, inspectable and excluded from graph history and what-if', async () => {
    const account = 'example-owner'
    const networkID = 'cloud:fixture-network'
    const resourceID = `projects/${account}/global/networks/fixture-vpc`
    const at = '2026-06-04T12:00:00Z'
    const requests: URLSearchParams[] = []
    const fallback = defaultFetch()
    let simulationRequests = 0
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/topology/whatif') simulationRequests += 1
      if (path !== '/v1/topology') return fallback(input, init)
      const params = new URL(String(input), 'https://probectl.test').searchParams
      requests.push(params)
      const graph = diamond()
      if (params.get('include_cloud') === 'true') {
        graph.cloud_latest_only = true
        graph.nodes.push({
          id: networkID,
          kind: 'cloud_network',
          label: 'fixture-vpc',
          cloud: {
            account,
            provider: 'gcp',
            location: 'global',
            resource_id: resourceID,
            type: 'vpc',
            cidrs: ['10.44.0.0/16'],
            observed_at: '2026-06-04T11:59:17Z',
          },
        })
      }
      return jsonResponse(graph)
    })

    renderApp(`/topology?at=${encodeURIComponent(at)}`)
    await screen.findByRole('group', { name: /topology graph/i })
    expect(requests.every((params) => !params.has('include_cloud'))).toBe(true)
    await userEvent.click(screen.getByText('History & filters'))
    const include = screen.getByRole('checkbox', { name: 'Show cloud inventory' })
    expect(include).not.toBeChecked()
    await userEvent.click(include)
    const network = await screen.findByRole('button', { name: 'cloud network fixture-vpc' })
    await userEvent.click(network)
    const inspector = screen.getByRole('heading', { name: /inspector/i }).closest('section')
    if (!inspector) throw new Error('missing inspector card')
    expect(within(inspector).getByText(resourceID)).toBeInTheDocument()
    expect(within(inspector).getByText('Google Cloud · example-owner · global')).toBeInTheDocument()
    expect(within(inspector).getByText('10.44.0.0/16')).toBeInTheDocument()
    expect(await screen.findByText('No node or edge changes in this interval.')).toBeInTheDocument()
    expect(screen.getByText(/latest complete snapshot from each source/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /simulate failure/i })).not.toBeInTheDocument()
    expect(requests.some((params) => params.get('include_cloud') === 'true')).toBe(true)
    expect(
      requests.filter((params) => params.has('include_cloud')).every((p) => p.get('at') === at),
    ).toBe(true)

    await userEvent.click(include)
    await screen.findByRole('group', { name: /topology graph/i })
    expect(
      screen.queryByRole('button', { name: 'cloud network fixture-vpc' }),
    ).not.toBeInTheDocument()

    cleanup()
    renderApp(
      pivotHref(
        '/topology',
        { filters: {}, selection: { kind: 'entity', id: networkID } },
        { include_cloud: 'true', preview: 'blast' },
      ),
    )
    expect(await screen.findByText(resourceID)).toBeInTheDocument()
    expect(simulationRequests).toBe(0)
  })

  test('refreshes an empty site mesh and clears cached rows after access is refused', async () => {
    const tenant = '00000000-0000-4000-8000-000000000101'
    const fallback = defaultFetch()
    let response: 'empty' | 'measured' | 'denied' = 'empty'
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (pathOf(input) !== '/v1/a2a/mesh') return fallback(input, init)
      if (response === 'denied') return jsonResponse({ error: { message: 'Forbidden' } }, 403)
      return jsonResponse({
        topology:
          response === 'empty'
            ? []
            : [
                {
                  tenant_id: tenant,
                  session_id: '000102030405060708090a0b0c0d0e0f',
                  from_site: 'Own east site',
                  to_site: 'Own west site',
                  initiator_agent: 'agent-east',
                  responder_agent: 'agent-west',
                  status: 'degraded',
                  created_at: '2026-11-23T15:14:00Z',
                  observed_at: '2026-11-23T15:14:01Z',
                  metrics: { 'loss.ratio': 0.25 },
                },
              ],
      })
    })
    renderApp('/topology', {
      me: { tenant_id: tenant, permissions: ['topology.read', 'agent.read'] },
    })
    expect(await screen.findByText('No live site mesh measurements')).toBeInTheDocument()

    response = 'measured'
    fireEvent.click(screen.getByRole('button', { name: 'Refresh site mesh' }))
    const mesh = await screen.findByRole('table', { name: 'Current directed site mesh edges' })
    expect(within(mesh).getByText('Own east site')).toBeInTheDocument()
    expect(within(mesh).getByText('Degraded')).toBeInTheDocument()

    response = 'denied'
    fireEvent.click(screen.getByRole('button', { name: 'Refresh site mesh' }))
    expect(await screen.findByText('Site mesh measurements unavailable')).toBeInTheDocument()
    expect(screen.queryByText('Own east site')).not.toBeInTheDocument()
  })

  test('shows the round trip and jitter of each site pair beside its loss', async () => {
    const tenant = '00000000-0000-4000-8000-000000000101'
    const fallback = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (pathOf(input) !== '/v1/a2a/mesh') return fallback(input, init)
      const edge = (
        session: string,
        from: string,
        to: string,
        status: string,
        metrics: Record<string, number>,
      ) => ({
        tenant_id: tenant,
        session_id: session,
        from_site: from,
        to_site: to,
        initiator_agent: `agent-${from}`,
        responder_agent: `agent-${to}`,
        status,
        created_at: '2026-12-21T09:00:00Z',
        observed_at: '2026-12-21T09:00:02Z',
        metrics,
      })
      return jsonResponse({
        topology: [
          edge('000102030405060708090a0b0c0d0e0f', 'east', 'west', 'healthy', {
            'loss.ratio': 0,
            'rtt.avg.ms': 0.418,
            'jitter.ms': 0.051,
          }),
          edge('101112131415161718191a1b1c1d1e1f', 'east', 'dark', 'degraded', { 'loss.ratio': 1 }),
        ],
      })
    })
    renderApp('/topology', {
      me: { tenant_id: tenant, permissions: ['topology.read', 'agent.read'] },
    })
    const mesh = await screen.findByRole('table', { name: 'Current directed site mesh edges' })
    expect(within(mesh).getByRole('columnheader', { name: 'Round trip' })).toBeInTheDocument()
    expect(within(mesh).getByRole('columnheader', { name: 'Jitter' })).toBeInTheDocument()
    const rows = within(mesh).getAllByRole('row')
    const healthy = rows.find((row) => within(row).queryByText('west'))
    const lost = rows.find((row) => within(row).queryByText('dark'))
    expect(healthy && within(healthy).getByText(/0\.42\s?ms/)).toBeTruthy()
    expect(healthy && within(healthy).getByText(/0\.05\s?ms/)).toBeTruthy()
    expect(lost && within(lost).getByText('100%')).toBeTruthy()
    expect(lost && within(lost).getAllByText('—')).toHaveLength(2)
  })

  test('canonical context projection keeps paired tenants and conflicts explicit', async () => {
    const cases = [
      {
        tenant: '00000000-0000-4000-8000-000000000101',
        context: '00000000-0000-4000-8000-000000000201',
        identity: '',
        status: 'conflict' as const,
      },
      {
        tenant: '00000000-0000-4000-8000-000000000102',
        context: '00000000-0000-4000-8000-000000000202',
        identity: '00000000-0000-4000-8000-000000000302',
        status: 'resolved' as const,
      },
    ]
    for (const fixture of cases) {
      const rest = defaultFetch()
      const requests: string[] = []
      vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'https://probectl.test')
        requests.push(url.toString())
        if (pathOf(input) === '/v1/entity-contexts') {
          return jsonResponse({
            items: [
              {
                tenant_id: fixture.tenant,
                context_id: fixture.context,
                site_id: fixture.tenant,
                vrf_id: fixture.context,
                site_label: fixture.tenant,
                vrf_label: fixture.context,
              },
            ],
          })
        }
        if (pathOf(input) === '/v1/topology') {
          return jsonResponse({
            topology_running: true,
            at: '2026-11-01T04:00:00Z',
            nodes: [
              {
                id: 'hop:10.0.0.1',
                kind: 'hop',
                label: '10.0.0.1',
                ...(url.searchParams.get('context_id')
                  ? {
                      canonical_status: fixture.status,
                      ...(fixture.identity ? { canonical_entity_id: fixture.identity } : {}),
                    }
                  : {}),
              },
            ],
            edges: [],
            ...(url.searchParams.get('context_id')
              ? {
                  canonical_context_id: fixture.context,
                  canonical_projection_current_at: '2026-11-01T04:25:00Z',
                  canonical_projection_truncated: false,
                }
              : {}),
          })
        }
        return rest(input, init)
      })
      renderApp('/topology', {
        me: {
          tenant_id: fixture.tenant,
          permissions: ['topology.read', 'entities.read', 'metrics.read'],
        },
      })
      await screen.findByRole('group', { name: /topology graph/i })
      await userEvent.click(screen.getByText(/history & filters/i))
      fireEvent.change(screen.getByRole('combobox', { name: 'Canonical routing context' }), {
        target: { value: fixture.context },
      })
      await waitFor(() =>
        expect(
          requests.some((url) => new URL(url).searchParams.get('context_id') === fixture.context),
        ).toBe(true),
      )
      expect(await screen.findByText(/Canonical identities are current as of/)).toBeInTheDocument()
      const graph = screen.getByRole('group', { name: /topology graph/i })
      await userEvent.click(within(graph).getByRole('button', { name: 'hop 10.0.0.1' }))
      expect(await screen.findByText('Current canonical identity')).toBeInTheDocument()
      expect(
        screen.getByText(
          (text, element) => element?.tagName === 'DD' && text.startsWith(fixture.status),
        ),
      ).toBeInTheDocument()
      if (fixture.identity) expect(screen.getByText(fixture.identity)).toBeInTheDocument()
      else expect(screen.queryByText(cases[1].identity)).not.toBeInTheDocument()
      expect(requests.every((url) => !new URL(url).searchParams.has('tenant_id'))).toBe(true)
      cleanup()
    }
  })
  test('populated topology renders the same physical adjacency as device evidence', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/topology')

    const graph = await screen.findByRole('group', { name: /topology graph/i })
    expect(within(graph).getByRole('button', { name: 'device edge-r1' })).toBeInTheDocument()
    expect(within(graph).getByRole('button', { name: 'device leaf-1' })).toBeInTheDocument()
    expect(screen.getByText(/^physical$/i)).toBeInTheDocument()
  })

  test('renders the graph, inspects a node, simulates a failure', async () => {
    vi.stubGlobal('fetch', stub())
    renderApp('/topology')

    const graph = await screen.findByRole('group', { name: /topology graph/i })
    // All node kinds render.
    expect(within(graph).getByRole('button', { name: 'agent probe-1' })).toBeInTheDocument()
    expect(within(graph).getByRole('button', { name: 'service api' })).toBeInTheDocument()

    // Narrow screens get an explicit, position-aware alternative to hidden
    // horizontal overflow; wide screens use the same control as an overview receipt.
    const navigator = screen.getByRole('group', { name: /graph exploration controls/i })
    expect(within(navigator).getByText(/column 1 of 4 · agent/i)).toBeInTheDocument()
    expect(within(navigator).getByRole('button', { name: /previous/i })).toBeDisabled()
    expect(within(navigator).getByRole('button', { name: /next/i })).toBeEnabled()

    // Coverage honesty surfaces on the graph card.
    expect(screen.getByText(/no routing-plane/)).toBeInTheDocument()

    // Drill down: click the hop, inspector shows it.
    await userEvent.click(within(graph).getByRole('button', { name: 'hop 10.0.0.2' }))
    const inspector = screen.getByRole('heading', { name: /inspector/i }).closest('section')
    if (!inspector) throw new Error('missing inspector card')
    expect(within(inspector).getByText('hop:10.0.0.2')).toBeInTheDocument()

    // Simulate: the impact panel reports the reroute with the alternate route.
    await userEvent.click(screen.getByRole('button', { name: /simulate failure/i }))
    expect(await screen.findByText(/predicted impact/i)).toBeInTheDocument()
    expect(screen.getByText('1 path takes another way, 1 service is affected.')).toBeInTheDocument()
    const rerouted = screen.getByRole('list', { name: /rerouted paths/i })
    expect(within(rerouted).getByText('probe-1 → web')).toBeInTheDocument()
    expect(
      within(rerouted).getByText('alternate probe-1 → 10.0.0.1 → 10.0.0.3 → web'),
    ).toBeInTheDocument()
    expect(screen.getByRole('list', { name: /affected tests/i })).toHaveTextContent('probe-1 → web')
    expect(screen.getByLabelText(/simulation confidence/i)).toHaveTextContent(
      'medium confidence · 40% coverage',
    )
    expect(screen.getByText(/executes and prevents nothing/i)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /export audited json/i })).toHaveAttribute(
      'href',
      expect.stringContaining('/v1/topology/whatif/export?'),
    )
    // The SLO honesty note rides along.
    expect(screen.getByText(/slo impact not wired/i)).toBeInTheDocument()
  })

  test('the page can be left after a prediction', async () => {
    // Browsers answer scrollIntoView with a promise now, and React called that when the page went away.
    const scroll = vi.fn(() => Promise.resolve())
    vi.stubGlobal('fetch', stub())
    Object.defineProperty(Element.prototype, 'scrollIntoView', {
      configurable: true,
      value: scroll,
    })
    const failed = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const { unmount } = renderApp('/topology')
      const graph = await screen.findByRole('group', { name: /topology graph/i })
      await userEvent.click(within(graph).getByRole('button', { name: 'hop 10.0.0.2' }))
      await userEvent.click(screen.getByRole('button', { name: /simulate failure/i }))
      expect(await screen.findByText(/predicted impact/i)).toBeInTheDocument()
      expect(scroll).toHaveBeenCalled()
      expect(() => unmount()).not.toThrow()
      expect(failed).not.toHaveBeenCalled()
    } finally {
      failed.mockRestore()
      delete (Element.prototype as Partial<Element>).scrollIntoView
    }
  })

  test('the answer uses the names of the map, and says so when it knows of nothing', async () => {
    const simulate = async () => {
      const graph = await screen.findByRole('group', { name: /topology graph/i })
      await userEvent.click(within(graph).getByRole('button', { name: 'hop 10.0.0.2' }))
      await userEvent.click(screen.getByRole('button', { name: /simulate failure/i }))
      expect(await screen.findByText(/predicted impact/i)).toBeInTheDocument()
    }
    vi.stubGlobal('fetch', stub())
    const { unmount } = renderApp('/topology')
    await simulate()
    expect(await screen.findAllByText('probe-1 → web')).toHaveLength(2)
    expect(screen.queryByText(/Nothing that probectl has seen/)).not.toBeInTheDocument()
    unmount()

    vi.stubGlobal(
      'fetch',
      stub({
        ...impactFixture(),
        rerouted_paths: [],
        impacted_tests: [],
        impacted_services: [],
      }),
    )
    renderApp('/topology')
    await simulate()
    expect(screen.getByText('Nothing that probectl has seen goes through it:')).toBeInTheDocument()
  })

  test('a router that nothing known needs still carries the traffic of its own flow records', async () => {
    const router = { id: 'device:198.18.0.2', kind: 'device', label: 'edge-hq' }
    const asked: string[] = []
    const impact: WhatIfImpact = {
      ...impactFixture(),
      target: router.id,
      target_kind: 'device',
      rerouted_paths: [],
      impacted_tests: [],
      impacted_services: [],
    }
    const base = stub(impact)
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/v1/flows/top')) {
        asked.push(url)
        return jsonResponse({
          items: [{ key: '198.18.0.2', bytes: 600_000_000, packets: 1, flows: 1 }],
          measured_seconds: 600,
        })
      }
      if (url.includes('/v1/topology') && init?.method !== 'POST')
        return jsonResponse({ ...diamond(), nodes: [...diamond().nodes, router] })
      return base(input, init)
    })
    renderApp('/topology', { me: { permissions: ['topology.read', 'flow.read'] } })
    const graph = await screen.findByRole('group', { name: /topology graph/i })
    await userEvent.click(within(graph).getByRole('button', { name: 'device edge-hq' }))
    await userEvent.click(screen.getByRole('button', { name: /simulate failure/i }))
    expect(await screen.findByText(/^If edge-hq fails/)).toBeInTheDocument()
    const headline = await screen.findByText('Traffic goes through it,')
    expect(headline.closest('p')).toHaveTextContent(
      'Traffic goes through it, about 8 Mbps by its own flow records. No path, test, service or prefix that probectl has seen does, so it cannot say what would break.',
    )
    expect(new URL(asked[0], 'https://probectl.invalid').searchParams.getAll('filter')).toEqual([
      'exporter:198.18.0.2',
    ])
  })

  test('keyboard: nodes are focusable and Enter selects', async () => {
    vi.stubGlobal('fetch', stub())
    renderApp('/topology')

    const node = await screen.findByRole('button', { name: 'agent probe-1' })
    node.focus()
    await userEvent.keyboard('{Enter}')
    const inspector = screen.getByRole('heading', { name: /inspector/i }).closest('section')
    if (!inspector) throw new Error('missing inspector card')
    expect(within(inspector).getByText('agent:probe-1')).toBeInTheDocument()
  })

  test('search, kind, site, and tag filters update graph and complete list together', async () => {
    vi.stubGlobal('fetch', stub())
    renderApp('/topology')

    await screen.findByRole('group', { name: /topology graph/i })
    await userEvent.selectOptions(screen.getByLabelText('Kind'), 'service')
    await userEvent.selectOptions(screen.getByLabelText('Site'), 'core')
    await userEvent.selectOptions(screen.getByLabelText('Tag'), 'api')

    const graph = screen.getByRole('group', { name: /topology graph/i })
    const table = screen.getByRole('table', { name: /topology nodes/i })
    expect(within(graph).getByRole('button', { name: 'service api' })).toBeInTheDocument()
    expect(within(table).getByRole('button', { name: 'api' })).toBeInTheDocument()
    expect(within(table).queryByRole('button', { name: 'db' })).toBeNull()

    const search = screen.getByLabelText(/search topology/i)
    fireEvent.change(search, { target: { value: 'probe-1' } })
    expect(search).toHaveValue('probe-1')
    expect(within(table).getByRole('button', { name: 'api' })).toBeInTheDocument()
    await waitFor(() => {
      const updatedTable = screen.getByRole('table', { name: /topology nodes/i })
      expect(within(updatedTable).queryByRole('button', { name: 'api' })).toBeNull()
    })
  })

  test('honesty: unwired topology renders as not wired', async () => {
    vi.stubGlobal('fetch', graphOnly({ topology_running: false, nodes: [], edges: [] }))
    renderApp('/topology')
    expect(await screen.findByText(/topology not wired/i)).toBeInTheDocument()
  })

  test('a11y: the topology page passes the axe baseline', async () => {
    vi.stubGlobal('fetch', stub())
    const { container } = renderApp('/topology')
    await screen.findByRole('group', { name: /topology graph/i })
    const results = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } }, // jsdom cannot compute
    })
    expect(results.violations).toEqual([])
  })

  test('dense graphs are capped but hidden nodes stay reachable through list and search', async () => {
    const big = diamond()
    big.nodes = Array.from({ length: 500 }, (_, i) => ({
      id: i === 499 ? 'service:hidden-target' : `hop:10.1.${Math.floor(i / 250)}.${i % 250}`,
      kind: i === 499 ? 'service' : 'hop',
      label: i === 499 ? 'zz-hidden-target' : `node-${String(i).padStart(3, '0')}`,
      site: i === 499 ? 'core' : 'edge',
      tags: i === 499 ? ['critical', 'prod'] : ['bulk'],
    }))
    big.edges = []
    vi.stubGlobal('fetch', graphOnly(big))
    renderApp('/topology')
    expect(await screen.findByText(/showing 120 of 500 nodes/i)).toBeInTheDocument()

    const graph = screen.getByRole('group', { name: /topology graph/i })
    expect(within(graph).getAllByRole('button')).toHaveLength(120)
    expect(within(graph).queryByRole('button', { name: 'service zz-hidden-target' })).toBeNull()

    const table = screen.getByRole('table', { name: /topology nodes/i })
    expect(within(table).getByText(/showing 200 of 500/i)).toBeInTheDocument()
    expect(within(table).queryByRole('button', { name: 'zz-hidden-target' })).toBeNull()

    await userEvent.click(screen.getByText(/history & filters/i))
    fireEvent.change(screen.getByLabelText(/search topology/i), {
      target: { value: 'zz-hidden-target' },
    })
    expect(
      await within(graph).findByRole('button', { name: 'service zz-hidden-target' }),
    ).toBeInTheDocument()
    expect(
      await within(table).findByRole('button', { name: 'zz-hidden-target' }),
    ).toBeInTheDocument()
  }, 20_000)

  test('UTC time travel: picking a time refetches with ?at=', async () => {
    const fetcher = stub()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/topology')
    await screen.findByRole('group', { name: /topology graph/i })

    await userEvent.click(screen.getByText(/history & filters/i))
    const input = screen.getByLabelText(/as of/i)
    const selectedTime = '2026-06-04T11:00'
    const expectedAt = '2026-06-04T11:00:00.000Z'
    fireEvent.change(input, { target: { value: selectedTime } })
    await waitFor(() => {
      const urls = (
        fetcher as unknown as { mock: { calls: [RequestInfo | URL][] } }
      ).mock.calls.map((c) => String(c[0]))
      expect(
        urls.some((u) => {
          const request = new URL(u, 'https://probectl.test')
          return (
            request.pathname === '/v1/topology' && request.searchParams.get('at') === expectedAt
          )
        }),
      ).toBe(true)
    })
  })
})
