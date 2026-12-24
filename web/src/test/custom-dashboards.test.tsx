// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { onePerAgent } from '../api/customDashboards'
import { boardSnapshot } from '../routes/customDashboards/boardSnapshot'
import { renderApp } from './renderApp'

afterEach(() => vi.unstubAllGlobals())

const T1 = '11111111-1111-4111-8111-111111111111'
const T2 = '22222222-2222-4222-8222-222222222222'
const BOARD = '33333333-3333-4333-8333-333333333333'
const TENANT = '00000000-0000-0000-0000-000000000001'

const tests = [
  {
    id: T1,
    tenant_id: TENANT,
    name: 'checkout-https',
    type: 'http',
    target: 'https://checkout.example.test',
    enabled: true,
    created_at: '2026-12-01T00:00:00Z',
    health: { state: 'failing', agents_failing: 1, agents_reporting: 1, recent: [] },
  },
  {
    id: T2,
    tenant_id: TENANT,
    name: 'edge-dns',
    type: 'dns',
    target: 'edge.example.test',
    enabled: true,
    created_at: '2026-12-01T00:00:00Z',
    health: { state: 'passing', agents_failing: 0, agents_reporting: 1, recent: [] },
  },
]

const permissions = ['metrics.read', 'metrics.write', 'test.read', 'alert.read', 'incident.read']

function board(overrides: Record<string, unknown> = {}) {
  return {
    id: BOARD,
    tenant_id: TENANT,
    owner_id: 'u_test',
    name: 'NOC wall',
    shared: true,
    created_at: '2026-12-17T09:00:00Z',
    updated_at: '2026-12-17T09:00:00Z',
    layout: {
      window: '1h',
      panels: [
        {
          id: 'p1',
          kind: 'test_metric',
          title: 'Checkout latency',
          width: 'full',
          metric: 'latency',
          test_ids: [T1, T2],
        },
        { id: 'p2', kind: 'stat', title: 'Failing now', width: 'half', metric: 'failing_tests' },
        { id: 'p3', kind: 'alerts', title: 'Checkout alerts', width: 'half', test_ids: [T1] },
        { id: 'p4', kind: 'flow_top', title: 'Talkers', width: 'half' },
      ],
    },
    ...overrides,
  }
}

const now = Math.floor(Date.now() / 1000)
const matrix = {
  status: 'success',
  data: {
    resultType: 'matrix',
    result: [
      {
        metric: { __name__: 'probectl_probe_duration_seconds', test_id: T1, agent_id: 'agent-a' },
        values: [
          [now - 120, '0.120'],
          [now - 60, '0.140'],
        ],
      },
    ],
  },
}

const alerts = {
  evaluator_running: true,
  items: [
    {
      fingerprint: 'fp-1',
      evaluation_fingerprint: 'e1',
      rule_id: 'r1',
      rule_name: 'checkout failing (service down)',
      severity: 'critical',
      metric: 'probectl_probe_success',
      labels: { test_id: T1 },
      value: 0,
      reason: 'down',
      since: '2026-12-17T08:59:00Z',
      last_seen_at: '2026-12-17T09:00:00Z',
    },
    {
      fingerprint: 'fp-2',
      evaluation_fingerprint: 'e2',
      rule_id: 'r2',
      rule_name: 'edge-dns slow',
      severity: 'warning',
      metric: 'probectl_probe_duration_seconds',
      labels: { test_id: T2 },
      value: 2,
      reason: 'slow',
      since: '2026-12-17T08:58:00Z',
      last_seen_at: '2026-12-17T09:00:00Z',
    },
  ],
}

function stub(extra?: (path: string, init?: RequestInit) => Response | undefined) {
  const fallback = defaultFetch()
  const queries: string[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    const handled = extra?.(path, init)
    if (handled) return Promise.resolve(handled)
    if (path === '/v1/tests') return Promise.resolve(jsonResponse({ items: tests }))
    if (path === '/v1/alerts/active') return Promise.resolve(jsonResponse(alerts))
    if (path === '/v1/grafana/api/v1/query_range') {
      const query = new URL(String(input), 'https://ui.test').searchParams.get('query') ?? ''
      queries.push(query)
      // Only checkout-https has samples; edge-dns has none in the window.
      return Promise.resolve(
        jsonResponse(
          query.includes(T1)
            ? matrix
            : { status: 'success', data: { resultType: 'matrix', result: [] } },
        ),
      )
    }
    if (path === '/v1/flows/top')
      return Promise.resolve(
        jsonResponse({
          items: [
            {
              key: '10.0.0.5',
              detail: '203.0.113.9',
              bytes: 5 * 1024 * 1024,
              packets: 10,
              flows: 2,
            },
          ],
        }),
      )
    return fallback(input, init)
  })
  return queries
}

test('a user builds a board from panels, orders them and saves it', async () => {
  const posted: unknown[] = []
  stub((path, init) => {
    if (path === '/v1/custom-dashboards' && init?.method === 'POST') {
      posted.push(JSON.parse(String(init.body)))
      return jsonResponse(board(), 201)
    }
    if (path === `/v1/custom-dashboards/${BOARD}`) return jsonResponse(board())
    return undefined
  })
  renderApp('/dashboards/custom/new', { me: { permissions } })
  expect(await screen.findByRole('heading', { name: 'Build a dashboard' })).toBeInTheDocument()

  await userEvent.type(screen.getByLabelText('Name'), 'NOC wall')
  await userEvent.selectOptions(screen.getByLabelText('Window'), '15m')
  await userEvent.click(screen.getByLabelText('Share with everyone in this tenant'))

  // A test chart: the title follows the choice until the user edits it.
  await userEvent.click(await screen.findByLabelText('checkout-https'))
  expect(screen.getByLabelText('Panel title')).toHaveValue('checkout-https: Latency (ms)')
  await userEvent.click(screen.getByLabelText('Full width'))
  await userEvent.click(screen.getByRole('button', { name: 'Add panel' }))

  // A live count.
  await userEvent.selectOptions(screen.getByLabelText('What to show'), 'stat')
  await userEvent.selectOptions(screen.getByLabelText('Count'), 'firing_alerts')
  await userEvent.click(screen.getByRole('button', { name: 'Add panel' }))

  const list = screen.getByRole('list', { name: 'Panels' })
  expect(within(list).getAllByRole('listitem')).toHaveLength(2)
  await userEvent.click(screen.getByRole('button', { name: 'Move Firing alerts up' }))

  await userEvent.click(screen.getByRole('button', { name: 'Save dashboard' }))
  await waitFor(() => expect(posted).toHaveLength(1))
  expect(posted[0]).toEqual({
    name: 'NOC wall',
    shared: true,
    layout: {
      window: '15m',
      panels: [
        {
          id: expect.any(String),
          kind: 'stat',
          title: 'Firing alerts',
          width: 'half',
          metric: 'firing_alerts',
        },
        {
          id: expect.any(String),
          kind: 'test_metric',
          title: 'checkout-https: Latency (ms)',
          width: 'full',
          metric: 'latency',
          test_ids: [T1],
        },
      ],
    },
  })
  // Saving opens the board.
  expect(await screen.findByRole('heading', { name: 'NOC wall' })).toBeInTheDocument()
})

test('a test chart needs a test, and a board needs a name and a panel', async () => {
  stub()
  renderApp('/dashboards/custom/new', { me: { permissions } })
  await screen.findByRole('heading', { name: 'Build a dashboard' })
  await userEvent.click(screen.getByRole('button', { name: 'Save dashboard' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Give the dashboard a name.')
  await userEvent.type(screen.getByLabelText('Name'), 'Empty')
  await userEvent.click(screen.getByRole('button', { name: 'Save dashboard' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Add at least one panel.')
  await userEvent.click(screen.getByRole('button', { name: 'Add panel' }))
  expect(await screen.findByText('Choose at least one test.')).toBeInTheDocument()
})

test('a board shows live panels for its own window and tests', async () => {
  const queries = stub((path) =>
    path === `/v1/custom-dashboards/${BOARD}` ? jsonResponse(board()) : undefined,
  )
  renderApp(`/dashboards/custom/${BOARD}`, { me: { permissions } })
  expect(await screen.findByRole('heading', { name: 'NOC wall' })).toBeInTheDocument()
  expect(screen.getByText('Last 1 hour · refreshes every 30 seconds')).toBeInTheDocument()

  // The chart reads the same series the alert engine evaluates, for this test only.
  expect(
    await screen.findByRole('region', {
      name: /Checkout latency: Latency \(ms\) for checkout-https, edge-dns exact sample values/,
    }),
  ).toBeInTheDocument()
  expect(queries).toContain(`probectl_probe_duration_seconds{test_id="${T1}"}`)
  // A chosen test with nothing in the window is named, not silently dropped.
  expect(screen.getByText('No measurements in this window for edge-dns.')).toBeInTheDocument()

  // Live count of failing tests.
  await waitFor(() =>
    expect(document.querySelector('[data-custom-stat="failing_tests"]')).toHaveTextContent('1'),
  )
  // Alerts filtered to the board's test.
  expect(await screen.findByText('checkout failing (service down)')).toBeInTheDocument()
  expect(screen.queryByText('edge-dns slow')).toBeNull()
  // Top talkers.
  expect(await screen.findByText('10.0.0.5 → 203.0.113.9')).toBeInTheDocument()
  expect(screen.getByText('5 MiB')).toBeInTheDocument()
  expect(screen.getByText('12 Kbps')).toBeInTheDocument()

  // The owner can edit and delete.
  expect(screen.getByRole('button', { name: 'Edit' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Delete' })).toBeInTheDocument()
})

test('a grid says which test is slow or failing from where', async () => {
  const series = (test: string, agent: string, values: number[]) => ({
    metric: { test_id: test, agent_id: agent },
    values: values.map((value, i) => [now - 60 * (values.length - i), String(value)]),
  })
  const grid = (metric: string) => ({
    id: metric,
    kind: 'test_grid',
    title: metric,
    width: 'full',
    metric,
    test_ids: [T1, T2],
  })
  stub((path) => {
    if (path === `/v1/custom-dashboards/${BOARD}`)
      return jsonResponse(
        board({ layout: { window: '1h', panels: [grid('availability'), grid('latency')] } }),
      )
    if (path === '/v1/agents')
      return jsonResponse({
        items: [
          { id: 'agent-a', name: 'hq', status: 'online' },
          { id: 'agent-b', name: 'branch', status: 'online' },
        ],
      })
    return undefined
  })
  const before = globalThis.fetch
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) !== '/v1/grafana/api/v1/query_range') return before(input, init)
    const query = new URL(String(input), 'https://ui.test').searchParams.get('query') ?? ''
    const result = query.includes(T2)
      ? [series(T2, 'agent-a', query.includes('success') ? [1, 1] : [0.02, 0.02])]
      : query.includes('success')
        ? [series(T1, 'agent-a', [1, 1, 1, 1]), series(T1, 'agent-b', [1, 0, 1, 1])]
        : [series(T1, 'agent-a', [0.05, 0.05]), series(T1, 'agent-b', [0.24, 0.26])]
    return Promise.resolve(jsonResponse({ status: 'success', data: { result } }))
  })
  renderApp(`/dashboards/custom/${BOARD}`, { me: { permissions } })

  const works = await screen.findByRole('table', { name: 'availability: Availability (%)' })
  expect(
    within(works)
      .getAllByRole('columnheader')
      .map((each) => each.textContent),
  ).toEqual(['Test', 'branch', 'hq'])
  const checkout = within(works).getByRole('row', { name: /checkout-https/ })
  expect(within(checkout).getByText('75%')).toHaveClass('text-destructive')
  expect(within(checkout).getByText('100%')).toHaveClass('text-status-success')
  // An agent that does not run a test has no color in its row.
  expect(within(works).getByRole('row', { name: /edge-dns/ })).toHaveTextContent('—')

  const takes = await screen.findByRole('table', { name: 'latency: Latency (ms)' })
  const slow = within(takes).getByRole('row', { name: /checkout-https/ })
  expect(within(slow).getByText('250 ms')).toHaveClass('text-destructive')
  expect(within(slow).getByText('50 ms')).toHaveClass('text-status-success')
  expect(screen.getByText('Green from 99%, yellow from 95%.')).toBeInTheDocument()
})

test('a board can chart traffic by site', async () => {
  const posted: { layout: { panels: unknown[] } }[] = []
  const queries = stub((path, init) => {
    if (path === '/v1/custom-dashboards' && init?.method === 'POST') {
      posted.push(JSON.parse(String(init.body)) as (typeof posted)[number])
      return jsonResponse(
        board({
          layout: {
            window: '1h',
            panels: [{ id: 'p1', kind: 'flow_chart', title: 'Traffic by site', metric: 'site' }],
          },
        }),
        201,
      )
    }
    if (path === `/v1/custom-dashboards/${BOARD}`)
      return jsonResponse(
        board({
          layout: {
            window: '1h',
            panels: [{ id: 'p1', kind: 'flow_chart', title: 'Traffic by site', metric: 'site' }],
          },
        }),
      )
    return undefined
  })
  renderApp('/dashboards/custom/new', { me: { permissions } })
  await userEvent.type(await screen.findByLabelText('Name'), 'Sites')
  await userEvent.selectOptions(screen.getByLabelText('What to show'), 'flow_chart')
  await userEvent.selectOptions(screen.getByLabelText('Split by'), 'site')
  expect(screen.getByLabelText('Panel title')).toHaveValue('Traffic by site')
  await userEvent.click(screen.getByRole('button', { name: 'Add panel' }))
  await userEvent.click(screen.getByRole('button', { name: 'Save dashboard' }))
  await waitFor(() => expect(posted).toHaveLength(1))
  expect(posted[0].layout.panels[0]).toMatchObject({ kind: 'flow_chart', metric: 'site' })
  await waitFor(() => expect(queries).toContain('probectl_flow_bits_per_second{by="site"}'))
})

test('a snapshot is a file that shows the board and does nothing', async () => {
  stub((path) => (path === `/v1/custom-dashboards/${BOARD}` ? jsonResponse(board()) : undefined))
  const files: { name: string; blob: Blob }[] = []
  let pending: Blob | undefined
  vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
    pending = blob as Blob
    return 'blob:snapshot'
  })
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    if (pending) files.push({ name: this.download, blob: pending })
  })
  renderApp(`/dashboards/custom/${BOARD}`, { me: { permissions } })
  await screen.findByText('checkout failing (service down)')
  await screen.findByText('10.0.0.5 → 203.0.113.9')
  await userEvent.click(screen.getByRole('button', { name: 'Save a snapshot' }))
  expect(files).toHaveLength(1)
  expect(files[0].name).toMatch(/^NOC-wall-.*\.html$/)
  const html = await new Promise<string>((done) => {
    const reader = new FileReader()
    reader.onload = () => done(String(reader.result))
    reader.readAsText(files[0].blob)
  })
  expect(html).toContain('checkout failing (service down)')
  expect(html).toContain('10.0.0.5 → 203.0.113.9')
  expect(html).toContain("default-src 'none'")
  expect(html).not.toMatch(/<(script|button|a|input|select|details|canvas)[\s>]/)
  expect(screen.getByText(/look at it before you send it/)).toBeInTheDocument()
  click.mockRestore()
  vi.restoreAllMocks()
})

test('a chart in a snapshot is the picture on the page', () => {
  const page = document.createElement('div')
  page.innerHTML =
    '<canvas style="width: 40px"></canvas><button>Edit</button><a href="/tests/1" class="x">shop &amp; co</a>'
  const canvas = page.querySelector('canvas')!
  canvas.toDataURL = () => 'data:image/png;base64,QQ=='
  const html = boardSnapshot(page, 'A <board>', 'now')
  expect(html).toContain('<title>A &lt;board&gt;</title>')
  expect(html).toContain('src="data:image/png;base64,QQ=="')
  expect(html).toContain('style="width: 40px;"')
  expect(html).toContain('shop &amp; co')
  expect(html).not.toContain('/tests/1')
  expect(html).not.toContain('Edit')
  expect(page.querySelector('button')).not.toBeNull()
})

test('someone else’s shared board is read-only, and a missing one says so', async () => {
  stub((path) => {
    if (path === `/v1/custom-dashboards/${BOARD}`)
      return jsonResponse(board({ owner_id: 'someone-else' }))
    if (path === '/v1/custom-dashboards/44444444-4444-4444-8444-444444444444')
      return jsonResponse(
        { error: { code: 'not_found', message: 'custom dashboard not found' } },
        404,
      )
    return undefined
  })
  const { unmount } = renderApp(`/dashboards/custom/${BOARD}`, { me: { permissions } })
  expect(await screen.findByRole('heading', { name: 'NOC wall' })).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull()
  unmount()
  renderApp('/dashboards/custom/44444444-4444-4444-8444-444444444444', { me: { permissions } })
  expect(
    await screen.findByText('This dashboard does not exist or is not shared with you.'),
  ).toBeInTheDocument()
})

test('the dashboards page lists custom boards and offers to build one', async () => {
  stub((path, init) =>
    path === '/v1/custom-dashboards' && (init?.method ?? 'GET') === 'GET'
      ? jsonResponse({ items: [board()] })
      : undefined,
  )
  renderApp('/dashboards', { me: { permissions } })
  expect(await screen.findByRole('link', { name: 'NOC wall' })).toHaveAttribute(
    'href',
    `/dashboards/custom/${BOARD}`,
  )
  expect(screen.getByText('Panels: 4')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Build a dashboard' })).toHaveAttribute(
    'href',
    '/dashboards/custom/new',
  )
})

test('a test that got another target stays one line for each agent', () => {
  const series = (agentID: string, points: [number, number][]) => ({
    testID: 'shop',
    agentID,
    points: points.map(([ts, value]) => ({ ts, value })),
  })
  // The store repeats the last value of the old series for a while after the new one began.
  const old = series('hq', [
    [1, 10],
    [2, 11],
    [3, 11],
    [4, 11],
  ])
  const next = series('hq', [
    [3, 90],
    [4, 91],
    [5, 92],
  ])
  const branch = series('branch', [[2, 5]])
  for (const stored of [
    [old, next, branch],
    [next, branch, old],
  ])
    expect(
      onePerAgent(stored).map(({ agentID, points }) => [agentID, points.map((p) => p.value)]),
    ).toEqual(
      expect.arrayContaining([
        ['hq', [10, 11, 90, 91, 92]],
        ['branch', [5]],
      ]),
    )
  expect(onePerAgent([old, next, branch])).toHaveLength(2)
  expect(onePerAgent([series('hq', [])])).toEqual([series('hq', [])])
})
