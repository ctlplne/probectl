// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest'
import type {
  BGPRoute,
  BGPRouteList,
  BGPRouter,
  BGPVisibilityMonitorInput,
  BGPWatchedPrefix,
  PublicDataSource,
} from '../api/sdk.gen'
import type { BgpEvent } from '../api/planes'
import { FRR_CHOICES, FRR_CONNECT } from '../routes/bgpRouterCommands'
import { jsonResponse } from './fetchStub'
import { renderApp } from './renderApp'

const since = '2026-12-26T03:40:16Z'
const routerID = '7e000000-0000-4000-8000-000000000001'

const router: BGPRouter = {
  id: routerID,
  agent_id: '7d000000-0000-4000-8000-000000000001',
  agent: 'r-dc',
  agent_online: true,
  name: 'r-dc',
  description: 'FRRouting 10.7.1',
  connected_at: '2026-12-26T03:00:00Z',
  heard_at: since,
  neighbors: [
    { id: 1, asn: 64510, up_since: '2026-12-26T03:00:00Z', prefixes: 1 },
    { id: 2, address: '10.20.2.1', asn: 64501, up_since: '2026-12-26T03:00:00Z', prefixes: 14 },
    { id: 3, address: '10.20.2.5', asn: 64502, down_since: since, prefixes: 0 },
  ],
}

const stolen: BGPRoute = {
  router_id: routerID,
  router: 'r-dc',
  router_connected: true,
  router_heard_at: since,
  prefix: '198.51.100.0/25',
  neighbor: '10.20.2.1',
  neighbor_asn: 64501,
  origin: 64666,
  path: [64501, 64900, 64666],
  since,
  used: true,
  rpki: 'invalid',
}

const watch: BGPWatchedPrefix = {
  id: '10000000-0000-4000-8000-000000000001',
  prefix: '198.51.100.0/24',
  minimum_visible_basis_points: 9500,
  alert_on_partial: false,
  alert_on_loss: true,
  alert_on_origin: true,
  alert_on_rpki_invalid: true,
  alert_on_path: false,
  expected_origins: [64510],
  created_at: '2026-12-26T03:10:00Z',
  origins: [],
  smaller: [],
  smaller_count: 0,
  smaller_more: false,
  routers: [
    {
      router_id: routerID,
      router: 'r-dc',
      connected: true,
      tells_own: true,
      origins: [{ asn: 64510, peers: 0, rpki: 'valid' }],
    },
  ],
  findings: [
    {
      kind: 'unexpected_origin',
      prefix: '198.51.100.0/25',
      asn: 64666,
      collector: `router/${routerID}`,
      router: 'r-dc',
      peers: 1,
      since,
      told: true,
    },
  ],
}

describe('the own routers', () => {
  // The page is a chunk of its own. The first test must not wait for it.
  beforeAll(() => import('../routes/PlanesPage'), 60_000)

  let routers: BGPRouter[]
  let watches: BGPWatchedPrefix[]
  let events: BgpEvent[]
  let invalid: Partial<BGPRouteList>
  let saved: BGPVisibilityMonitorInput[]
  let removed: string[]
  let origins: Partial<PublicDataSource>

  beforeEach(() => {
    ;[routers, watches, events, invalid, saved, removed] = [[router], [watch], [], {}, [], []]
    origins = {}
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://t.invalid')
        if (init?.method === 'DELETE') {
          removed.push(url.pathname)
          routers = []
          return new Response(null, { status: 204 })
        }
        if (url.pathname === '/v1/bgp/visibility' && init?.method === 'PUT') {
          saved.push(JSON.parse(String(init.body)))
          return jsonResponse(watch)
        }
        if (url.pathname === '/v1/bgp/visibility') return jsonResponse({ items: watches })
        if (url.pathname === '/v1/bgp/routers')
          return jsonResponse({ items: routers, bgp_running: routers.length > 0 })
        if (url.pathname === '/v1/bgp/events')
          return jsonResponse({ items: events, bgp_running: true })
        if (url.pathname === '/v1/bgp/routes')
          return jsonResponse({
            items: [stolen],
            bgp_running: true,
            truncated: false,
            signed_origins: { on: true, current: true, records: 600_000 },
            compared: 14,
            invalid: 1,
            ...(url.searchParams.get('rpki') ? invalid : {}),
          })
        if (url.pathname.endsWith('/paths'))
          return jsonResponse({
            coverage: 'retained_points',
            effective_limit: 1000,
            monitor: watch,
            withheld: 0,
            items: [
              {
                id: 'change-1',
                kind: 'announcement',
                vantage: 'v',
                observed_at: since,
                has_path_id: false,
                path_id: 0,
                operation: 0,
                sequence: '1',
                source_epoch: '1',
                source_kind: 'router',
                current: { segments: [{ Kind: 2, Values: stolen.path }], facts: {} },
                router: { ...stolen, view: 'accepted' },
              },
            ],
          })
        if (url.pathname === '/v1/agents/enroll-tokens')
          return jsonResponse({
            id: 'token-1',
            token: 'pjt_example',
            tenant_id: '00000000-0000-0000-0000-000000000001',
            expires_at: '2026-12-26T05:00:00Z',
            server_cert_pin: 'ab'.repeat(32),
          })
        if (url.pathname === '/v1/public-data')
          return jsonResponse({
            changeable: true,
            items: ['networks', 'routes', 'route-origins'].map((source) => ({
              source,
              on: source === 'route-origins',
              decided_by: 'console',
              items: 1,
              status: 'ok',
              last_success: since,
              ...(source === 'route-origins' ? origins : {}),
            })),
          })
        return jsonResponse({ items: [], nodes: [], edges: [] })
      }),
    )
  })
  afterEach(() => vi.unstubAllGlobals())

  const open = (
    path = '/planes/bgp',
    permissions = ['agent.read', 'agent.write', 'alert.write', 'events.read'],
  ) => renderApp(path, { me: { permissions } })

  test('say who their neighbors are, and which session is down', async () => {
    open()
    const table = await screen.findByRole('table', { name: 'Your routers' })
    const [, row] = within(table).getAllByRole('row')
    expect(row).toHaveTextContent(/r-dc.*Connected.*heard by the agent r-dc/)
    expect(row).toHaveTextContent(
      /AS64501 10\.20\.2\.1.*14 networks.*AS64502 10\.20\.2\.5.*down since/,
    )
    expect(row).not.toHaveTextContent('AS64510')
    expect(screen.queryByRole('button', { name: /Actions for r-dc/ })).toBeNull()
    expect(
      screen.getByRole('button', {
        name: 'Open BGP routing: 1, of your own routers heard',
      }),
    ).toHaveTextContent('observed')
  })

  test('are connected in three steps, and show up by themselves', async () => {
    const user = userEvent.setup()
    routers = []
    open()
    await user.click(await screen.findByRole('button', { name: 'Connect a BGP router' }))
    const dialog = await screen.findByRole('dialog', { name: 'Connect a BGP router' })
    const server = within(dialog).getByLabelText('Address of this server')
    await user.clear(server)
    await user.type(server, 'https://control.example:8443')
    await user.click(within(dialog).getByRole('button', { name: 'Make the install command' }))
    await waitFor(() =>
      expect(within(dialog).getAllByLabelText('Install command')[0]).toHaveTextContent(
        /sudo probectl-agent join .*--routes$/s,
      ),
    )
    expect(within(dialog).getByLabelText(/^First: which routes/)).toHaveTextContent('loc-rib')
    expect(within(dialog).getByLabelText(/^Then: what its neighbors/)).toHaveTextContent(
      /post-policy.*bmp connect 127\.0\.0\.1 port 1790.*write memory/s,
    )
    await user.selectOptions(
      within(dialog).getByLabelText('Is there a probectl agent on that computer?'),
      'package',
    )
    expect(within(dialog).getByText('sudo probectl-agent routes on')).toBeInTheDocument()
    expect(within(dialog).queryByText('r-dc')).toBeNull()
    routers = [router]
    expect(await within(dialog).findByText('r-dc', {}, { timeout: 5_000 })).toBeInTheDocument()
    expect(within(dialog).getByText(/2 neighbors/)).toBeInTheDocument()
  }, 20_000)

  // FRRouting 8 does not say which networks it announces itself. Its owner watches their own network, and must not read
  // that nobody has a route to it.
  test('that do not tell of their own networks make no alarm', async () => {
    const quiet = { ...watch, findings: [] }
    watches = [
      { ...quiet, routers: [{ ...watch.routers[0], tells_own: false, origins: [] }] },
      {
        ...quiet,
        id: 'b',
        prefix: '192.0.2.0/24',
        routers: [{ ...watch.routers[0], origins: [] }],
      },
    ]
    open()
    const table = await screen.findByRole('table', { name: 'Watched prefixes' })
    const [, unheard, gone] = within(table).getAllByRole('row')
    expect(unheard).toHaveTextContent(/no neighbor of r-dc announces it.*Nobody else announces it/)
    expect(gone).toHaveTextContent(/r-dc has none.*Nobody sees it/)
  })

  // The agent beside the router was off, and the watched network still read "Fine". Nobody would have heard of a hijack.
  test('that are silent leave nothing looking fine', async () => {
    routers = [{ ...router, connected_at: undefined, lost_at: since, agent_online: false }]
    watches = [{ ...watch, findings: [], routers: [{ ...watch.routers[0], connected: false }] }]
    open()
    const watched = await screen.findByRole('table', { name: 'Watched prefixes' })
    expect(within(watched).getAllByRole('row')[1]).toHaveTextContent(
      /r-dc is silent.*Nobody watches it now/,
    )
    expect(watched).not.toHaveTextContent('Fine')
    const table = screen.getByRole('table', { name: 'Your routers' })
    expect(table).toHaveTextContent(/AS64501 10\.20\.2\.1.*14 networks when last heard/)
  })

  test('list what breaks the signed origins', async () => {
    invalid = {
      items: [{ ...stolen, signed: [{ prefix: '198.51.100.0/24', max_length: 24, asn: 64510 }] }],
    }
    open()
    const list = await screen.findByRole('region', { name: /Routes against their signed origin/ })
    expect(
      within(list).getByText(
        '1 of the 14 announcements that your routers hear break a signed origin.',
      ),
    ).toBeInTheDocument()
    const [, row] = within(list).getAllByRole('row')
    expect(row).toHaveTextContent(
      /198\.51\.100\.0\/25.*AS64666.*Invalid.*signed for AS64510, up to \/24.*r-dc.*AS64501 → AS64900 → AS64666.*Yes/,
    )
  })

  test('that do not say which route they use leave no empty column', async () => {
    invalid = { items: [{ ...stolen, used: undefined }] }
    open()
    const list = await screen.findByRole('region', { name: /Routes against their signed origin/ })
    const headers = within(list).getAllByRole('columnheader')
    expect(headers.map((header) => header.textContent)).toEqual([
      'Prefix',
      'Announced by',
      'Router',
      'Path',
      'Since',
    ])
  })

  test('do not call a missing list of signed origins good news', async () => {
    invalid = {
      items: [],
      invalid: 0,
      compared: 0,
      signed_origins: { on: true, current: false, records: 6, as_of: '2026-12-25T00:00:00Z' },
    }
    open()
    const list = await screen.findByRole('region', { name: /Routes against their signed origin/ })
    expect(within(list).getByRole('status')).toHaveTextContent(
      /was made Dec 25, 2026.* too old, so nothing is compared/,
    )
    expect(screen.queryByText(/breaks a signed origin/)).toBeNull()
  })

  test('are compared with a list of your own, and the page does not speak of a download', async () => {
    invalid = {
      items: [],
      invalid: 0,
      compared: 0,
      signed_origins: { on: true, current: false, records: 0 },
    }
    origins = {
      decided_by: 'server',
      own_file: true,
      status: 'failed',
      detail: 'The server cannot use this file. Its log says why.',
    }
    open('/planes/bgp', ['events.read', 'governance.read'])
    const list = await screen.findByRole('region', { name: /Routes against their signed origin/ })
    expect(await within(list).findByRole('alert')).toHaveTextContent('Its log says why.')
    expect(list).toHaveTextContent('From a file on your server.')
    expect(list).not.toHaveTextContent('Cloudflare')
    expect(list).not.toHaveTextContent('downloads')
  })

  test('that are gone can be removed', async () => {
    const user = userEvent.setup()
    routers = [{ ...router, connected_at: undefined, lost_at: since, agent_online: false }]
    open()
    expect(await screen.findByText(/r-dc, which is offline/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Actions for r-dc' }))
    await user.click(screen.getByRole('menuitem', { name: 'Remove' }))
    await user.click(
      within(await screen.findByRole('dialog', { name: 'Remove r-dc?' })).getByRole('button', {
        name: 'Remove',
      }),
    )
    expect(await screen.findByText('No router tells its routes yet')).toBeInTheDocument()
    expect(removed).toEqual([`/v1/bgp/routers/${routerID}`])
  })

  // The way that an evaluator had to find by hand: an incident leads here, and the page says who, which part, seen
  // where, since when, whether it is still so, and what to do (DPR-1387, DPR-1397).
  test('answer for a stolen network without any public table', async () => {
    const user = userEvent.setup()
    events = [
      {
        id: 'i1',
        incident_id: 'i1',
        kind: 'bgp.possible_hijack',
        severity: 'critical',
        title: '',
        prefix: '198.51.100.0/25',
        occurred_at: since,
        lasting: true,
        attributes: {
          collector: 'r-dc',
          new_origin_asn: '64666',
          new_as_path: '64501,64900,64666',
        },
      },
      {
        id: 'i2',
        incident_id: 'i2',
        kind: 'bgp.neighbor_down',
        severity: 'warning',
        title: '',
        target: 'r-dc 10.20.2.5',
        occurred_at: since,
        lasting: true,
        over_at: '2026-12-26T04:00:00Z',
      },
      {
        id: 'i3',
        incident_id: 'i3',
        kind: 'bgp.path_change',
        severity: 'warning',
        title: 'The way from r-dc to 203.0.113.0/24 changed',
        summary: 'It was AS64501, and is AS64502 now.',
        prefix: '203.0.113.0/24',
        occurred_at: since,
        attributes: { collector: 'r-dc', old_way: 'AS64501', new_way: 'AS64502' },
      },
    ]
    open('/planes/bgp?prefix=198.51.100.0%2F24')
    const answer = await screen.findByRole('region', { name: '198.51.100.0/24' })
    const alarm = within(answer).getByRole('alert')
    expect(alarm).toHaveTextContent(
      /AS64666 announces 198\.51\.100\.0\/25, and you did not expect it\. ?Since .*, heard by r-dc\./,
    )
    const now = await within(answer).findByRole('table', {
      name: 'As your own routers have it now',
    })
    expect(within(now).getAllByRole('row')[1]).toHaveTextContent(/AS64666.*r-dc.*Yes/)
    await user.click(within(answer).getByText('What to do first'))
    expect(within(answer).getByText(/if it does not allow \/25/)).toBeInTheDocument()
    const changes = await within(answer).findByRole('table', { name: /What changed/ })
    expect(within(changes).getAllByRole('row')[1]).toHaveTextContent(
      /Announced.*r-dc.*from AS64501/,
    )

    const listed = screen.getByRole('table', { name: 'Watched prefixes' })
    expect(within(listed).getAllByRole('row')[1]).toHaveTextContent(
      /AS64510.*r-dc has a route.*Someone else announces it/,
    )
    expect(
      screen.getByRole('button', {
        name: 'Open BGP routing: 1, still going on, newest first in the BGP tab',
      }),
    ).toBeInTheDocument()
    const strip = within(answer)
      .getByRole('img', { name: /^Changes per quarter/ })
      .closest('figure')
    const [from, until] = [...(strip?.querySelectorAll('time') ?? [])].map((time) =>
      Date.parse(time.dateTime),
    )
    expect(until - from).toBe(24 * 3_600_000)
    expect(Date.now() - until).toBeLessThan(60_000)

    const found = screen.getByRole('table', { name: 'BGP routing anomalies' })
    const [, going, over, way] = within(found).getAllByRole('row')
    expect(going).toHaveTextContent(/Possible hijack.*Still so/)
    expect(over).toHaveTextContent(/Session down.*Over/)
    expect(way).toHaveTextContent(/Another way.*It was AS64501, and is AS64502 now\./)
    expect(way).not.toHaveTextContent('Unknown')

    await user.click(within(answer).getByRole('button', { name: 'Change what you are told' }))
    const dialog = await screen.findByRole('dialog', { name: 'Watch 198.51.100.0/24' })
    await user.click(within(dialog).getByLabelText(/one of my routers reaches it another way/))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(saved).toHaveLength(1))
    expect(saved[0]).toMatchObject({ alert_on_path: true, expected_origins: [64510] })
  }, 20_000)
})

// A command that an older version does not know stops the ones after it, so it must stand apart from what is saved.
test('the commands for a router only make it talk', () => {
  expect(FRR_CHOICES).not.toContain('write memory')
  for (const line of [FRR_CHOICES, FRR_CONNECT]) {
    const said = [...line.matchAll(/-c '([^']+)'/g)].map((match) => match[1])
    expect(
      said.filter(
        (each) => !/^(configure terminal|router bgp|bmp .*|end|write memory)$/.test(each),
      ),
    ).toEqual([])
  }
})
