// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import type {
  BGPASPathEvent,
  BGPVisibilityMonitorInput,
  BGPWatchedPrefix,
  PeeringCandidateList,
  PublicDataSource,
} from '../api/sdk.gen'
import {
  networksOf,
  parseNetworks,
  pathsNow,
  prefixMeant,
  prefixState,
  routeChanges,
} from '../routes/routeLookup'
import { jsonResponse } from './fetchStub'
import { renderApp } from './renderApp'

const at = '2026-12-23T00:15:00Z'

function event(kind: BGPASPathEvent['kind'], vantage: string, minute: number, path: number[] = []) {
  const stage = {
    segments: [{ Kind: 2, Values: path }],
    facts: { origin_ambiguous: false, possible_origins: [], selection_length: path.length },
  }
  return {
    id: `${vantage}-${minute}-${kind}`,
    kind,
    vantage,
    observed_at: new Date(Date.parse(at) + minute * 60_000).toISOString(),
    has_path_id: false,
    path_id: 0,
    operation: 1,
    sequence: '1',
    source_epoch: '1',
    source_kind: 'public_mrt',
    ...(path.length > 0 ? { current: stage } : {}),
    public_source: { collector: 'route-views2', peer_asn: Number(vantage), peer_address: 'x' },
  } as unknown as BGPASPathEvent
}

function prefix(over: Partial<BGPWatchedPrefix> = {}): BGPWatchedPrefix {
  return {
    id: '10000000-0000-4000-8000-000000000001',
    prefix: '203.0.113.0/24',
    minimum_visible_basis_points: 9500,
    alert_on_partial: false,
    alert_on_loss: false,
    alert_on_origin: false,
    alert_on_rpki_invalid: false,
    alert_on_path: false,
    routers: [],
    expected_origins: [],
    findings: [],
    created_at: at,
    origins: [{ asn: 64500, name: 'Example Net', peers: 17, rpki: 'valid' }],
    smaller: [],
    smaller_count: 0,
    smaller_more: false,
    latest: {
      source: 'routeviews',
      collector: 'route-views2',
      observed_at: at,
      archive_clock: at,
      baseline_clock: at,
      baseline_sha256: 'a'.repeat(64),
      archive_sha256: 'a'.repeat(64),
      availability: 'available',
      policy_version: 'routeviews-full-table-v1',
      minimum_peer_routes: 800000,
      counts: {
        eligible_peers: 17,
        visible_peers: 17,
        ambiguous_origin_peers: 0,
        origins: [{ asn: 64500, peers: 17 }],
      },
    },
    ...over,
  }
}

const carrier: NonNullable<BGPWatchedPrefix['larger']> = {
  prefix: '203.0.112.0/20',
  origins: [{ asn: 64510, name: 'Carrier', peers: 17, rpki: 'valid' }],
}

function unannounced(over: Partial<BGPWatchedPrefix>): BGPWatchedPrefix {
  const item = prefix({ origins: [], ...over })
  const counts = { eligible_peers: 17, visible_peers: 0, ambiguous_origin_peers: 0, origins: [] }
  return { ...item, latest: { ...item.latest!, counts } }
}

describe('what a person means and what the routes say', () => {
  test.each([
    ['203.0.113.0/24', '203.0.113.0/24'],
    [' 203.0.113.77/24 ', '203.0.113.0/24'],
    ['8.8.8.8', '8.8.8.0/24'],
    ['10.255.0.0/12', '10.240.0.0/12'],
    ['0.0.0.0/0', '0.0.0.0/0'],
    ['2001:4860:4860::8888', '2001:4860:4860::/48'],
    ['2001:DB8:0:0:1:0:0:1/64', '2001:db8::/64'],
    ['2001:db8:ffff::/33', '2001:db8:8000::/33'],
    ['::1/128', '::1/128'],
    ['1:0:0:2:0:0:0:3/128', '1:0:0:2::3/128'],
    ['256.0.0.1', undefined],
    ['203.0.113.0/33', undefined],
    ['203.0.113', undefined],
    ['2001:db8:::1', undefined],
    ['1:2:3:4:5:6:7:8:9', undefined],
    ['example.com', undefined],
    ['203.0.113.0/24/1', undefined],
    ['', undefined],
  ])('%s is %s', (text, want) => {
    expect(prefixMeant(text)).toBe(want)
  })

  test('network numbers', () => {
    expect(parseNetworks('AS64500, 64501 as64500')).toEqual([64500, 64501])
    expect(parseNetworks('')).toEqual([])
    expect(parseNetworks('64500, google')).toBeUndefined()
    expect(parseNetworks('4294967296')).toBeUndefined()
  })

  test('the paths in use now, and what changed', () => {
    const events = [
      event('baseline', '64496', 0, [64496, 64510, 64510, 64500]),
      event('baseline', '64497', 0, [64497, 64500]),
      event('baseline', '64498', 0, [64498, 64500]),
      event('path_change', '64497', 20, [64496, 64510, 64500]),
      event('withdrawal', '64498', 25),
    ]
    // A repeated network only makes a path look longer: it is one step.
    expect(networksOf(events[0].current)).toEqual([64496, 64510, 64500])
    expect(pathsNow(events)).toEqual([{ through: [64510], from: [64496] }])
    expect(pathsNow(events.slice(0, 3))).toEqual([
      { through: [], from: [64497, 64498] },
      { through: [64510], from: [64496] },
    ])
    expect(routeChanges(events).map((each) => each.kind)).toEqual(['withdrawal', 'path_change'])
  })

  test.each([
    ['reading', { latest: undefined }],
    [
      'hijack',
      {
        findings: [
          {
            kind: 'unexpected_origin' as const,
            prefix: '203.0.113.128/25',
            asn: 64666,
            collector: 'route-views2',
            peers: 2,
            since: at,
            told: true,
          },
        ],
      },
    ],
    ['invalid', { origins: [{ asn: 64500, peers: 17, rpki: 'invalid' as const }] }],
    ['fine', {}],
  ])('a prefix is %s', (state, over) => {
    expect(prefixState(prefix(over))).toBe(state)
  })

  test('a prefix without a route of its own is gone only for those who watch it', () => {
    const item = unannounced({ larger: carrier })
    expect(prefixState(item)).toBe('carried')
    expect(prefixState({ ...item, alert_on_loss: true })).toBe('gone')
    expect(prefixState(unannounced({ smaller_count: 3 }))).toBe('parts')
    expect(prefixState(unannounced({}))).toBe('gone')
  })
})

describe('Planes > BGP', () => {
  let items: BGPWatchedPrefix[]
  let on: PublicDataSource['source'][]
  let saved: BGPVisibilityMonitorInput[]
  let peers: Partial<PeeringCandidateList>
  let asked: string[]
  let tableRead: boolean

  beforeEach(() => {
    ;[items, on, saved, asked] = [[], ['routes', 'route-origins', 'networks'], [], []]
    peers = {}
    tableRead = true
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://t.invalid')
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
        if (url.pathname === '/v1/bgp/visibility' && init?.method === 'PUT') {
          saved.push(body)
          const known = items.find((item) => item.prefix === body.prefix)
          const added = { ...body, id: `added-${items.length}`, latest: undefined }
          const next = known ? { ...known, ...body } : prefix(added)
          items = [...items.filter((item) => item !== known), next]
          return jsonResponse(next)
        }
        if (url.pathname === '/v1/bgp/visibility') return jsonResponse({ items })
        if (url.pathname.endsWith('/paths'))
          return jsonResponse({
            coverage: 'retained_points',
            effective_limit: 1000,
            monitor: items[0],
            items: [
              event('baseline', '64496', 0, [64496, 64510, 64500]),
              event('path_change', '64496', 20, [64496, 64666]),
            ],
          })
        if (url.pathname === '/v1/opendata/networks') {
          asked.push(url.searchParams.get('asn') ?? '')
          return jsonResponse({ configured: true, items: [{ asn: 64666, name: 'Stranger' }] })
        }
        if (url.pathname === '/v1/flows/peering-candidates') {
          asked.push(url.search)
          return jsonResponse({
            items: [],
            window_seconds: 86_400,
            measured_seconds: 86_400,
            ingest_running: true,
            networks_known: true,
            directory_on: on.includes('networks'),
            own_exchanges: [],
            ...peers,
          })
        }
        if (url.pathname.startsWith('/v1/public-data/')) {
          on = [...on, url.pathname.split('/')[3] as PublicDataSource['source']]
          return jsonResponse({})
        }
        if (url.pathname === '/v1/public-data')
          return jsonResponse({
            changeable: true,
            items: (['networks', 'outages', 'routes', 'route-origins', 'threats'] as const).map(
              (source) => ({
                source,
                on: on.includes(source),
                decided_by: 'console',
                items: 1,
                ...(on.includes(source)
                  ? { status: 'ok', ...(tableRead ? { last_success: '2026-12-24T09:00:00Z' } : {}) }
                  : {}),
              }),
            ),
          })
        return jsonResponse({ items: [], nodes: [], edges: [] })
      }),
    )
  })
  afterEach(() => vi.unstubAllGlobals())

  const everything = [
    'events.read',
    'alert.write',
    'entities.read',
    'flow.read',
    'topology.read',
    'governance.read',
    'governance.write',
  ]
  const open = (permissions = everything) => renderApp('/planes/bgp', { me: { permissions } })

  test('looking up an address asks for its block and says how long it takes', async () => {
    const user = userEvent.setup()
    open()
    await user.type(await screen.findByLabelText('Prefix or address'), '203.0.113.9')
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(await screen.findByText(/This takes a few seconds/)).toBeInTheDocument()
    expect(saved).toEqual([{ prefix: '203.0.113.0/24', minimum_visible_basis_points: 9500 }])
  })

  test('the first look says that a whole table has to come first', async () => {
    const user = userEvent.setup()
    tableRead = false
    open()
    await user.type(await screen.findByLabelText('Prefix or address'), '203.0.113.9')
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(await screen.findByText(/The first time this takes a few minutes/)).toBeInTheDocument()
    expect(screen.queryByText(/This takes a few seconds/)).toBeNull()
  })

  test('a word is no prefix', async () => {
    const user = userEvent.setup()
    open()
    await user.type(await screen.findByLabelText('Prefix or address'), 'google')
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(screen.getByText(/Enter an address block such as/)).toBeInTheDocument()
    expect(saved).toEqual([])
  })

  test('the answer names who announces it, who sees it and how it got there', async () => {
    const user = userEvent.setup()
    items = [
      prefix({
        findings: [
          {
            kind: 'unexpected_origin',
            prefix: '203.0.113.128/25',
            asn: 64666,
            collector: 'route-views2',
            peers: 2,
            since: at,
            told: true,
          },
        ],
        expected_origins: [64500],
        alert_on_origin: true,
      }),
    ]
    open()
    await user.click(await screen.findByRole('button', { name: 'Open 203.0.113.0/24' }))
    const answer = await screen.findByRole('region', { name: '203.0.113.0/24' })
    expect(
      await within(answer).findByText(
        'Stranger (AS64666) announces 203.0.113.128/25, and you did not expect it.',
      ),
    ).toBeInTheDocument()
    expect(within(answer).getByText('Example Net (AS64500)')).toBeInTheDocument()
    expect(within(answer).getByText('17 of 17 networks')).toBeInTheDocument()
    expect(within(answer).getByText('Valid')).toBeInTheDocument()
    const paths = await within(answer).findByRole('table', { name: 'How networks reach it' })
    expect(within(paths).getByText('directly')).toBeInTheDocument()
    const changes = within(answer).getByRole('table', { name: /What changed/ })
    expect(within(changes).getByText('New path')).toBeInTheDocument()
    expect(within(answer).getByText(/RouteViews Project, CC BY 4.0/)).toBeInTheDocument()
  })

  test('a prefix without a route of its own leads to the block that carries it', async () => {
    const user = userEvent.setup()
    items = [unannounced({ larger: carrier })]
    open()
    expect(await screen.findByText('Part of a larger block')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Open 203.0.113.0/24' }))
    expect(
      await screen.findByText(
        '203.0.113.0/24 has no route of its own. Its traffic follows 203.0.112.0/20, announced by Carrier (AS64510).',
      ),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Look up 203.0.112.0/20' }))
    expect(await screen.findByRole('region', { name: '203.0.112.0/20' })).toBeInTheDocument()
    expect(saved).toEqual([{ prefix: '203.0.112.0/20', minimum_visible_basis_points: 9500 }])
  })

  test('a block announced only in parts lists them', async () => {
    const user = userEvent.setup()
    const part = { prefix: '203.0.113.128/25', origins: carrier.origins }
    items = [unannounced({ smaller: [part], smaller_count: 256, smaller_more: true })]
    open()
    await user.click(await screen.findByRole('button', { name: 'Open 203.0.113.0/24' }))
    expect(await screen.findByText(/only smaller parts of it/)).toBeInTheDocument()
    const parts = screen.getByRole('table', { name: 'Smaller routes inside it (256+)' })
    expect(within(parts).getByText('Carrier (AS64510)')).toBeInTheDocument()
    expect(screen.getByText('The first 1 of 256+.')).toBeInTheDocument()
  })

  test('watching a prefix starts from who announces it today', async () => {
    const user = userEvent.setup()
    items = [prefix()]
    open()
    expect(await screen.findByText('not watched')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Actions for 203.0.113.0/24' }))
    await user.click(screen.getByRole('menuitem', { name: 'Watch this prefix' }))
    const dialog = await screen.findByRole('dialog', { name: 'Watch 203.0.113.0/24' })
    const networks = within(dialog).getByLabelText('Networks that may announce it')
    expect(networks).toHaveValue('AS64500')
    await user.clear(networks)
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(within(dialog).getByText('Say which networks may announce it.')).toBeInTheDocument()
    await user.type(networks, 'AS64500, 64501')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(await screen.findByText('Watching 203.0.113.0/24')).toBeInTheDocument()
    expect(saved).toEqual([
      {
        prefix: '203.0.113.0/24',
        minimum_visible_basis_points: 9500,
        expected_origins: [64500, 64501],
        alert_on_origin: true,
        alert_on_rpki_invalid: true,
        alert_on_loss: true,
        alert_on_partial: true,
        alert_on_path: false,
      },
    ])
    expect(screen.queryByText('not watched')).toBeNull()
  })

  test('a reader opens what others looked up and changes nothing', async () => {
    items = [prefix()]
    open(['events.read'])
    expect(await screen.findByRole('button', { name: 'Open 203.0.113.0/24' })).toBeInTheDocument()
    expect(screen.queryByLabelText('Prefix or address')).toBeNull()
    expect(screen.queryByRole('button', { name: /Actions for/ })).toBeNull()
  })

  test('the public tables are turned on where they are needed', async () => {
    const user = userEvent.setup()
    on = []
    open()
    const turnOn = await screen.findByRole('button', { name: 'Turn on: Public routes' })
    expect(screen.getByText(/not even which prefix you look up/)).toBeInTheDocument()
    await user.click(turnOn)
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Turn on: Public routes' })).toBeNull(),
    )
  })

  test('the networks worth peering with', async () => {
    const user = userEvent.setup()
    peers = {
      own_exchanges: [{ id: 1, name: 'Alpha-IX' }],
      items: [
        {
          asn: 64500,
          name: 'Video Net',
          bytes_in: 1_080_000_000_000,
          bytes_out: 0,
          bits_per_second: 100_000_000,
          policy: 'Open',
          shared: [{ id: 1, name: 'Alpha-IX' }],
          exchanges: 9,
        },
        {
          asn: 64501,
          name: '',
          bytes_in: 1,
          bytes_out: 1,
          bits_per_second: 1,
          shared: [],
          exchanges: 3,
        },
      ],
    }
    open()
    await user.type(await screen.findByLabelText("Your network's number"), 'AS64510')
    await user.click(screen.getByRole('button', { name: 'Show' }))
    await waitFor(() => expect(asked.some((each) => each.includes('own_asn=64510'))).toBe(true))
    const table = await screen.findByRole('table', { name: 'Networks worth peering with' })
    const [, first, second] = within(table).getAllByRole('row')
    expect(first).toHaveTextContent(/Video Net.*AS64500.*100 Mbps.*Alpha-IX.*Yes, with anyone/)
    expect(screen.queryByText(/Your flows cover only/)).toBeNull()
    expect(second).toHaveTextContent(/AS64501.*at 3 exchanges, none of yours.*not published/)
  })
})
