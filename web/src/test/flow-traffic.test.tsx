// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, test, vi } from 'vitest'
import type { FlowSender } from '../api/flowSenders'
import type { FlowIngestQualityReceipt } from '../api/planes'
import { routerRows } from '../routes/flowRouters'
import { flowRateSeries, flowViewFrom, flowViewParams, type FlowView } from '../routes/flowView'
import { ROUTER_MAKES, routerCommands } from '../routes/routerCommands'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const at = (minute: number) => new Date(Date.UTC(2026, 11, 23, 10, minute)).toISOString()

describe('the traffic view', () => {
  test('is kept in the address, and comes back from it', () => {
    const view: FlowView = {
      by: 'exporter',
      range: '24h',
      filters: [
        { field: 'src', value: '2001:db8::1' },
        { field: 'group_as_name', value: 'A|B: C%' },
      ],
    }
    const params = new URLSearchParams(flowViewParams(view))
    expect(flowViewFrom((key) => params.get(key))).toEqual(view)
    // The first view adds nothing, and what nobody could have chosen is left out.
    expect(flowViewParams({ by: 'src', range: '1h', filters: [] })).toEqual({})
    const odd = new Map([
      ['flow_by', 'password'],
      ['flow_range', '99h'],
      ['flow_filters', 'tenant_id:b|src:%E0%A4%A|dst:|port:443'],
    ])
    expect(flowViewFrom((key) => odd.get(key))).toEqual({
      by: 'src',
      range: '1h',
      filters: [{ field: 'port', value: '443' }],
    })
  })

  test('draws bits per second, without the slices that the range cuts off', () => {
    const point = (ts: string, bytes: number) => ({ ts, key: 'HQ', bytes, packets: 1, flows: 1 })
    const answer = {
      items: [{ key: 'HQ', bytes: 1, packets: 1, flows: 1 }],
      series: [point(at(0), 5), point(at(3), 22_500), point(at(6), 45_000), point(at(60), 7)],
      series_limit: 6,
    }
    const { timestamps, series } = flowRateSeries(answer, '1h', Date.UTC(2026, 11, 23, 11, 1))
    expect(timestamps.slice(0, 2)).toEqual([at(3), at(6)])
    expect(series[0].values.slice(0, 3)).toEqual([1_000, 2_000, null])
    expect(timestamps).not.toContain(at(60))
    // Nothing was recorded between minute 6 and 15: a gap in the line, not a line across it.
    const holes = { ...answer, series: [point(at(6), 45_000), point(at(15), 22_500)] }
    const drawn = flowRateSeries(holes, '1h', Date.UTC(2026, 11, 23, 11, 1))
    expect(drawn.timestamps.map((ts) => Date.parse(ts))).toEqual(
      [6, 9, 12, 15].map((minute) => Date.parse(at(minute))),
    )
    expect(drawn.series[0].values).toEqual([2_000, null, null, 1_000])
    // Better a slice that is cut off than an empty chart.
    const young = { ...answer, series: [point(at(60), 22_500)] }
    expect(flowRateSeries(young, '1h', Date.UTC(2026, 11, 23, 11, 1)).timestamps).toEqual([at(60)])
  })

  test('opens on the traffic that a rule adds up, or hands it to the Explorer', async () => {
    const calls: string[] = []
    let filter: unknown = {
      mode: 'include',
      match: 'all',
      conditions: [{ field: 'exporter', op: 'eq', values: ['192.0.2.10'] }],
    }
    const ran: string[] = []
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/flows/top') calls.push(new URL(String(input), 'https://x.invalid').search)
      if (path === '/v1/flow-senders') return jsonResponse({ items: [], collectors: [] })
      if (path === '/v1/explorer/flow-views/rule-view')
        return jsonResponse({
          id: 'rule-view',
          version: 1,
          owner_id: 'someone',
          definition: { name: 'HQ over 200 Mbps', plan: { view: 'table', group_by: [], filter } },
        })
      if (path === '/v1/explorer/flow-views/rule-view/query') ran.push(path)
      return base(input, init)
    })
    const me = { permissions: ['flow.read', 'ai.query', 'flow.views.read'] }
    const first = renderApp('/planes/flow?traffic_of=rule-view&flow_range=6h', { me })
    await waitFor(() => expect(calls.at(-1)).toMatch(/by=pair.*window=6h/))
    expect(decodeURIComponent(calls.at(-1) ?? '')).toContain('exporter')
    first.unmount()

    filter = {
      mode: 'include',
      match: 'any',
      conditions: [
        { field: 'src_addr', op: 'cidr', values: ['192.0.2.0/24'] },
        { field: 'dst_addr', op: 'cidr', values: ['192.0.2.0/24'] },
      ],
    }
    renderApp('/planes/flow?traffic_of=rule-view', { me })
    expect(await screen.findByRole('heading', { name: 'Flow explorer' })).toBeVisible()
    await waitFor(() => expect(ran).toHaveLength(1)) // nobody had to press a button
  })

  test('draws all the traffic of a rule against its limit, until somebody looks at other traffic', async () => {
    const minute = Math.floor(Date.now() / 60_000) * 60_000
    const ago = (minutes: number) => new Date(minute - minutes * 60_000).toISOString()
    const asked: URLSearchParams[] = []
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/flow-senders')
        return jsonResponse({ items: [sender('192.0.2.10', 'hq-edge-1', 'HQ')], collectors: [] })
      if (path === '/v1/explorer/flow-views/rule-view')
        return jsonResponse({
          id: 'rule-view',
          version: 1,
          owner_id: 'someone',
          definition: {
            name: 'hq-edge-1 over 500 Kbps',
            plan: {
              view: 'table',
              group_by: [],
              filter: {
                mode: 'include',
                match: 'all',
                conditions: [{ field: 'exporter', op: 'eq', values: ['192.0.2.10'] }],
              },
            },
          },
        })
      if (path === '/v1/alerts/rules/rule-1/query-source')
        return jsonResponse({
          rule_id: 'rule-1',
          configured: true,
          stale_revision: false,
          rule_updated_at: at(0),
          lookback_seconds: 60,
          source: {
            view_id: 'rule-view',
            view_version: '1',
            every_seconds: 60,
            // 500 Kbps, as the bytes of a minute
            condition: {
              mode: 'threshold',
              metric: 'bytes:total',
              comparison: 'gt',
              threshold: '3750000',
            },
          },
        })
      if (path === '/v1/flows/top') {
        const query = new URL(String(input), 'https://x.invalid').searchParams
        asked.push(query)
        const key = query.get('by') === 'exporter' ? '192.0.2.10' : '10.0.0.7'
        const row = { key, bytes: 9_000_000, packets: 9, flows: 3 }
        return jsonResponse({
          items: [row],
          series: [3, 2].map((minutes) => ({ ...row, bytes: 4_800_000, ts: ago(minutes) })),
          series_limit: 1,
          measured_seconds: 3_600,
        })
      }
      return base(input, init)
    })
    const user = userEvent.setup()
    const me = { permissions: ['flow.read', 'ai.query', 'alert.read', 'flow.views.read'] }
    renderApp('/planes/flow?traffic_of=rule-view&rule=rule-1', { me })

    expect(await screen.findByText(/The rule allows 500 Kbps\./)).toBeVisible()
    // One line for everything that the rule counts, minute by minute, and one for its limit.
    expect(asked.map(String).some((one) => /by=exporter.*bucket=1m/.test(one))).toBe(true)
    expect(screen.getAllByText('The limit of the rule').length).toBeGreaterThan(0)
    expect(screen.getAllByText('640 Kbps').length).toBeGreaterThan(0)
    expect(screen.getAllByText('500 Kbps').length).toBeGreaterThan(0)
    // The router goes by its name, and without it this is no longer the traffic of the rule.
    await user.click(screen.getByRole('button', { name: /hq-edge-1/ }))
    await waitFor(() => expect(screen.queryByText(/The rule allows/)).toBeNull())
    expect(asked.at(-1)?.getAll('filter')).toEqual([])
  })

  test('traffic between private addresses is not called no traffic', async () => {
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      pathOf(input) === '/v1/flows/top'
        ? jsonResponse({ items: [], series: [], ingest_running: true, measured_seconds: 3600 })
        : base(input, init),
    )
    renderApp('/planes/flow?flow_by=as_name', { me: { permissions: ['flow.read'] } })
    expect(await screen.findByText('Nothing here has a network with a name')).toBeInTheDocument()
    expect(screen.queryByText('No traffic in this time')).toBeNull()
    await userEvent.selectOptions(screen.getByLabelText('Show by'), 'site')
    expect(await screen.findByText('No traffic in this time')).toBeInTheDocument()
  })

  test('ranks sites, names routers, and is saved and opened again', async () => {
    const calls: string[] = []
    let views: Record<string, unknown>[] = []
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      const url = new URL(String(input), 'https://x.invalid')
      if (path === '/v1/flows/top') {
        calls.push(url.search)
        const by = url.searchParams.get('by')
        return jsonResponse({
          items:
            by === 'site'
              ? [
                  { key: 'HQ', bytes: 450_000_000, packets: 9, flows: 3, exporter_count: 2 },
                  { key: 'Branch', bytes: 45_000_000, packets: 9, flows: 3, exporter_count: 1 },
                ]
              : [
                  {
                    key: '192.0.2.10',
                    detail: 'hq-edge-1',
                    bytes: 45_000_000,
                    packets: 9,
                    flows: 3,
                    exporter_count: 1,
                  },
                ],
          series: [],
          measured_seconds: 1_800,
        })
      }
      if (path === '/v1/inventory/views' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>
        views = [{ ...body, id: 'v1' }]
        return jsonResponse(views[0], 201)
      }
      if (path === '/v1/inventory/views/v1' && init?.method === 'DELETE') {
        views = []
        return new Response(null, { status: 204 })
      }
      if (path === '/v1/inventory/views') return jsonResponse({ items: views })
      return base(input, init)
    })
    const user = userEvent.setup()
    renderApp('/planes/flow', { me: { permissions: ['flow.read', 'agent.read', 'agent.write'] } })
    await user.selectOptions(await screen.findByLabelText('Show by'), 'site')
    await user.selectOptions(screen.getByLabelText('Over'), '6h')

    const table = await screen.findByRole('table', { name: 'Flow top talkers' })
    const hq = (await within(table).findByText('HQ')).closest('tr')!
    // 450 MB in the half hour since the first flow, not in the six hours that were asked for.
    expect(within(hq).getByText(/^2(\.0*)? Mbps$/)).toBeInTheDocument()
    expect(screen.getByText(/The first flow came .*rates are averages since then/)).toBeVisible()
    expect(calls.at(-1)).toContain('by=site&window=6h&bucket=15m')

    await user.type(screen.getByLabelText('View name'), 'Sites today')
    await user.click(screen.getByRole('button', { name: 'Save view' }))
    await waitFor(() =>
      expect(views[0]).toMatchObject({
        surface: 'flow',
        name: 'Sites today',
        filters: { flow_by: 'site', flow_range: '6h' },
      }),
    )
    // Look at something else, then open the view: it is there again at once.
    await user.selectOptions(screen.getByLabelText('Show by'), 'exporter')
    const routers = await screen.findByRole('table', { name: 'Flow top talkers' })
    expect(await within(routers).findByText('hq-edge-1')).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Saved views'), 'v1')
    expect(screen.getByLabelText('Show by')).toHaveValue('site')
    expect(screen.getByLabelText('Over')).toHaveValue('6h')
    expect(screen.getByLabelText('Saved views')).toHaveValue('v1')

    await user.click(screen.getByRole('button', { name: 'Delete view Sites today' }))
    await waitFor(() => expect(screen.getByText('None yet')).toBeInTheDocument())
  })
})

const sender = (address: string, name: string, site = ''): FlowSender => ({
  address,
  name,
  site,
  created_at: at(0),
  updated_at: at(0),
})

const receipt = (
  exporter_address: string,
  state: FlowIngestQualityReceipt['state'],
  protocol: FlowIngestQualityReceipt['protocol'] = 'ipfix',
) =>
  ({
    exporter_address,
    state,
    protocol,
    last_valid_record_at: state === 'refused' ? null : at(5),
    template_state: 'unknown',
    sampling_state: 'unknown',
    reason: 'sender_not_allowed',
    next_action: 'add_sender_to_allowed_sources',
    agent_id: 'a',
    window_started_at: at(4),
    window_ended_at: at(5),
    last_packet_at: at(5),
    packets_received: 1,
    records_decoded: 0,
    decode_error_packets: 0,
    template_misses: 0,
    queue_dropped_records: 0,
    emit_dropped_records: 0,
  }) satisfies FlowIngestQualityReceipt

describe('the routers', () => {
  test('are the ones people added and the ones that send, the urgent ones first', () => {
    const rows = routerRows(
      [sender('192.0.2.1', 'hq', 'HQ'), sender('192.0.2.2', 'new'), sender('192.0.2.3', 'old')],
      [
        receipt('192.0.2.1', 'healthy'),
        receipt('192.0.2.1', 'healthy', 'netflow9'),
        receipt('192.0.2.2', 'refused'),
        receipt('192.0.2.3', 'stale'),
        receipt('192.0.2.4', 'refused'),
        receipt('192.0.2.5', 'degraded'),
      ],
    )
    expect(rows.map((row) => [row.name || row.address, row.state, row.formats.join()])).toEqual([
      ['192.0.2.4', 'refused', 'IPFIX'],
      ['192.0.2.5', 'problem', 'IPFIX'],
      // It was turned away before it was added; now it is only waited for.
      ['new', 'waiting', 'IPFIX'],
      ['old', 'quiet', 'IPFIX'],
      ['hq', 'sending', 'IPFIX,NetFlow v9'],
    ])
    expect(rows.at(-1)).toMatchObject({ listed: true, site: 'HQ', lastRecordAt: at(5) })
  })

  test('are told the collector and the port in their own words', () => {
    for (const make of ROUTER_MAKES) {
      const commands = routerCommands(make, {
        collector: '198.51.100.7',
        router: '192.0.2.10',
        ports: { netflow: 9995, ipfix: 4739 },
      })
      if (make === 'other') {
        expect(commands).toBeUndefined()
        continue
      }
      expect(commands?.lines).toContain('198.51.100.7')
      expect(commands?.lines).toContain(String(commands?.port))
      expect(commands?.heard).toBe(make !== 'arista')
    }
    expect(
      routerCommands('cisco', { collector: 'c', router: 'r', ports: { netflow: 9995 } })?.port,
    ).toBe(9995)
  })

  function backend(
    options: { collectors?: unknown[]; arrives?: boolean; takesCollectors?: boolean } = {},
  ) {
    const saved: Record<string, unknown>[] = []
    const removed: string[] = []
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      const url = new URL(String(input), 'https://x.invalid')
      if (path.startsWith('/v1/flow-senders/')) {
        const address = decodeURIComponent(path.slice('/v1/flow-senders/'.length))
        if (init?.method === 'DELETE') {
          removed.push(address)
          return new Response(null, { status: 204 })
        }
        const body = JSON.parse(String(init?.body)) as { name: string; site: string }
        saved.push({ address, ...body })
        return jsonResponse(sender(address, body.name || address, body.site))
      }
      if (path === '/v1/flow-senders' && options.collectors)
        return jsonResponse({
          items: [],
          collectors: options.collectors,
          takes_collectors: options.takesCollectors ?? true,
        })
      if (path === '/v1/flows/top' && url.searchParams.getAll('filter')[0]?.startsWith('exporter:'))
        return jsonResponse({
          items: options.arrives ? [{ key: 'x', bytes: 1, packets: 1, flows: 1234 }] : [],
        })
      if (path === '/v1/api-tokens' && init?.method === 'POST') {
        saved.push(JSON.parse(String(init.body)) as Record<string, unknown>)
        return jsonResponse({ id: 't', name: 'x', token: 'made-for-the-collector' }, 201)
      }
      return base(input, init)
    })
    return { saved, removed }
  }
  const open = async (
    permissions = ['flow.read', 'agent.read', 'agent.write', 'security.keys'],
  ) => {
    const user = userEvent.setup()
    renderApp('/planes/flow', { me: { permissions } })
    await screen.findByRole('table', { name: 'Routers' })
    return user
  }

  test('one is connected from its address to its first record', async () => {
    const { saved } = backend({ arrives: true })
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Connect a router' }))
    const dialog = await screen.findByRole('dialog', { name: 'Connect a router' })
    await user.type(
      await within(dialog).findByLabelText('Address the router sends from'),
      '192.0.2.20',
    )
    await user.type(within(dialog).getByLabelText('Name'), 'branch-1')
    await user.type(within(dialog).getByLabelText('Site'), 'Branch')
    await user.click(within(dialog).getByRole('button', { name: 'Next' }))

    expect(
      await within(dialog).findByText(/listens at 198\.51\.100\.7: NetFlow 2055/),
    ).toBeVisible()
    expect(saved).toEqual([{ address: '192.0.2.20', name: 'branch-1', site: 'Branch' }])
    const commands = within(dialog).getByLabelText('Commands for the router')
    expect(commands).toHaveTextContent('destination 198.51.100.7')
    await user.selectOptions(within(dialog).getByLabelText('Make of the router'), 'juniper')
    expect(within(dialog).getByLabelText('Commands for the router')).toHaveTextContent(
      'inline-jflow source-address 192.0.2.20',
    )
    await waitFor(() =>
      expect(within(dialog).getByRole('status')).toHaveTextContent(/^Arrived1,234 flow records/),
    )
  })

  test('without a collector the way to one comes first', async () => {
    backend({ collectors: [] })
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Connect a router' }))
    const dialog = await screen.findByRole('dialog', { name: 'Connect a router' })
    await user.click(
      await within(dialog).findByRole('button', { name: 'Register a flow collector' }),
    )
    expect(await screen.findByRole('dialog', { name: /collector/i })).toBeInTheDocument()
  })

  // The form used to hand out the settings of a collector that could never reach this server (DPR-1340).
  test('says so when no collector can reach this server', async () => {
    backend({ collectors: [], takesCollectors: false })
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Connect a router' }))
    const dialog = await screen.findByRole('dialog', { name: 'Connect a router' })
    expect(
      await within(dialog).findByText('This installation cannot take flow records'),
    ).toBeInTheDocument()
    expect(within(dialog).queryByRole('button', { name: /register/i })).not.toBeInTheDocument()
  })

  test('a collector that keeps its own list is told how to take this one', async () => {
    const { saved } = backend({
      collectors: [
        {
          id: 'c1',
          name: 'old-flows',
          hostname: 'f',
          addresses: [],
          listeners: [],
          takes_list: false,
        },
      ],
    })
    const user = await open()
    await user.click(screen.getByRole('button', { name: 'Connect a router' }))
    const dialog = await screen.findByRole('dialog', { name: 'Connect a router' })
    await user.type(
      await within(dialog).findByLabelText('Address the router sends from'),
      '192.0.2.20',
    )
    await user.click(within(dialog).getByRole('button', { name: 'Next' }))
    expect(
      await within(dialog).findByText(/old-flows takes flow only from the routers/),
    ).toBeVisible()
    await user.click(within(dialog).getByRole('button', { name: 'Make its token' }))
    expect(await within(dialog).findByText('made-for-the-collector')).toBeVisible()
    expect(saved.at(-1)).toMatchObject({ scopes: ['flow.senders.collect'], expires_in_hours: 8760 })
    // Its address is not known, so the commands say where it belongs.
    expect(within(dialog).getByLabelText('Commands for the router')).toHaveTextContent(
      'destination COLLECTOR-ADDRESS',
    )
  })

  test('one that was turned away is allowed, and one on the list is removed', async () => {
    const { saved, removed } = backend()
    const base = globalThis.fetch
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      pathOf(input) === '/v1/flows/ingest-quality'
        ? jsonResponse({
            items: [receipt('192.0.2.77', 'refused', 'netflow')],
            ingest_running: true,
          })
        : base(input, init),
    )
    const user = await open()
    const table = screen.getByRole('table', { name: 'Routers' })
    expect(within(table).getByText('Not allowed')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Allow 192.0.2.77' }))
    const dialog = await screen.findByRole('dialog', { name: 'Take flow from this router' })
    expect(within(dialog).getByLabelText('Address the router sends from')).toHaveValue('192.0.2.77')
    await user.type(within(dialog).getByLabelText('Name'), 'lab')
    await user.click(within(dialog).getByRole('button', { name: 'Allow' }))
    await waitFor(() => expect(saved).toEqual([{ address: '192.0.2.77', name: 'lab', site: '' }]))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()

    await user.click(within(table).getByRole('button', { name: 'Actions for hq-edge-1' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Remove' }))
    const confirm = await screen.findByRole('dialog', {
      name: 'Stop taking flow from this router?',
    })
    await user.click(within(confirm).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(removed).toEqual(['192.0.2.10']))
  })

  test('are only looked at without the permission to change them', async () => {
    backend()
    await open(['flow.read'])
    const table = screen.getByRole('table', { name: 'Routers' })
    expect(within(table).queryByRole('button')).not.toBeInTheDocument()
  })
})
