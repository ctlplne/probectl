// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import type { AlertQueryCondition } from '../api/sdk.gen'
import { alertSentence, sourceCondition } from '../routes/alertWords'
import type { ActiveAlert } from '../api/alerts'
import {
  attackCondition,
  attackLimits,
  bytesFor,
  dropCommands,
  filterFor,
  pageFilters,
  networkMeant,
  VENDORS,
  type Vendor,
} from '../routes/trafficRule'
import { jsonResponse } from './fetchStub'
import { renderApp } from './renderApp'

const at = '2026-12-23T00:15:00Z'
const senders = [
  { address: '198.51.100.1', name: 'hq-1', site: 'HQ', created_at: at, updated_at: at },
  { address: '198.51.100.2', name: 'hq-2', site: 'HQ', created_at: at, updated_at: at },
  { address: '198.51.100.9', name: 'branch', created_at: at, updated_at: at },
]

describe('traffic rules', () => {
  test.each([
    ['203.0.113.10', '203.0.113.10/32'],
    [' 203.0.113.77/24', '203.0.113.0/24'],
    ['2001:DB8::1', '2001:db8::1/128'],
    ['2001:db8::/32', '2001:db8::/32'],
    ['example.com', undefined],
    ['', undefined],
  ])('%s is the network %s', (text, want) => {
    expect(networkMeant(text)).toBe(want)
  })

  test('megabits a second are bytes in a window', () => {
    expect(bytesFor(100, 60)).toBe('750000000')
    expect(bytesFor(0.5, 300)).toBe('18750000')
  })

  const over = (metric: string, threshold: string, seconds?: number, stale = false) =>
    sourceCondition({
      rule_id: 'r1',
      rule_updated_at: at,
      configured: true,
      stale_revision: stale,
      lookback_seconds: seconds,
      source: {
        view_id: 'v1',
        view_version: '1',
        every_seconds: 60,
        condition: { mode: 'threshold', metric, comparison: 'gt', threshold },
      },
    })
  const waits = (condition: AlertQueryCondition) =>
    sourceCondition({
      rule_id: 'r1',
      rule_updated_at: at,
      configured: true,
      stale_revision: false,
      source: { view_id: 'v1', view_version: '1', every_seconds: 60, condition },
    })

  test('the list of rules says the rate that was typed in, not the bytes that it became', () => {
    expect(over('bytes:total', bytesFor(50, 300), 300)).toBe(
      'above 50 Mbps, averaged over 5 minutes',
    )
    expect(over('packets:total', '600000', 60)).toBe(
      'above 10,000 packets a second, averaged over 1 minute',
    )
    expect(over('bps:p99', '20000000', 300)).toBe('above 20 Mbps')
    expect(over('pps:max', '1500')).toBe('above 1,500 packets a second')
    // A view with fixed times has no window to average over.
    expect(over('bytes:total', '1000')).toBe('above 1,000 bytes')
    expect(over('bytes:total', '1000', 300, true)).toMatch(/^on hold/)
    expect(
      waits({
        mode: 'ddos_assessment',
        ddos: attackCondition('1', { prefix: '203.0.113.0/24', mbps: 500, pps: 90_000 }),
      }),
    ).toBe('an attack on 203.0.113.0/24: above 500 Mbps or 90,000 packets a second')
    expect(waits({ mode: 'new_group' })).toMatch(/something new/)
    expect(waits({ mode: 'field_change' })).toMatch(/against the time before/)
  })

  test('a sentence keeps the name of a test as it was given', () => {
    const alert = { metric: 'probectl_probe_success', reason: 'fails' } as ActiveAlert
    expect(alertSentence({ ...alert, sentence: 'checkout page fails' })).toBe(
      'checkout page fails.',
    )
    expect(alertSentence({ ...alert, reason: 'the traffic stays above its limits' })).toBe(
      'The traffic stays above its limits.',
    )
  })

  test('which traffic a rule adds up', () => {
    const at = (what: Parameters<typeof filterFor>[0]) => filterFor(what, senders)
    expect(at({ kind: 'site', site: 'HQ' })?.conditions).toEqual([
      { field: 'exporter', op: 'in', values: ['198.51.100.1', '198.51.100.2'] },
    ])
    expect(at({ kind: 'site', site: 'Nowhere' })).toBeUndefined()
    expect(at({ kind: 'network', prefix: '203.0.113.0/24', direction: 'to' })?.conditions).toEqual([
      { field: 'dst_addr', op: 'cidr', values: ['203.0.113.0/24'] },
    ])
    expect(at({ kind: 'network', prefix: '203.0.113.0/24', direction: 'both' })).toMatchObject({
      match: 'any',
      conditions: [{ field: 'src_addr' }, { field: 'dst_addr' }],
    })
    expect(at({ kind: 'service', port: 53 })).toMatchObject({
      match: 'any',
      conditions: [{ field: 'src_port', values: ['53'] }, { field: 'dst_port' }],
    })
    expect(at({ kind: 'service', port: 0 })).toBeUndefined()
  })

  test('the traffic page shows what a rule adds up', () => {
    const shown = (what: Parameters<typeof filterFor>[0]) =>
      pageFilters(filterFor(what, senders), senders)
    expect(shown({ kind: 'router', address: '198.51.100.1' })).toEqual([
      { field: 'exporter', value: '198.51.100.1' },
    ])
    expect(shown({ kind: 'site', site: 'HQ' })).toEqual([{ field: 'site', value: 'HQ' }])
    expect(shown({ kind: 'network', prefix: '203.0.113.0/24', direction: 'to' })).toEqual([
      { field: 'dst', value: '203.0.113.0/24' },
    ])
    expect(shown({ kind: 'network', prefix: '203.0.113.0/24', direction: 'from' })).toEqual([
      { field: 'src', value: '203.0.113.0/24' },
    ])
    expect(shown({ kind: 'service', port: 53 })).toEqual([{ field: 'port', value: '53' }])
    // All traffic needs no filter. Traffic from or to a network is more than the page can say.
    expect(pageFilters(undefined, senders)).toEqual([])
    expect(shown({ kind: 'network', prefix: '203.0.113.0/24', direction: 'both' })).toBeUndefined()
    // A site that has another router since the rule was made is no longer what the rule adds up.
    const grown = [...senders, { ...senders[0], address: '198.51.100.77' }]
    expect(pageFilters(filterFor({ kind: 'site', site: 'HQ' }, senders), grown)).toBeUndefined()
  })

  test('the limits of an attack survive a round trip', () => {
    const limits = { prefix: '203.0.113.0/24', mbps: 250, pps: 40_000 }
    expect(attackLimits(attackCondition('3', limits))).toEqual(limits)
    expect(attackLimits(attackCondition('3', { prefix: '::1/128', mbps: 1.5 }))).toEqual({
      prefix: '::1/128',
      mbps: 1.5,
    })
  })

  // The lines follow each vendor's own reference. Every one of them can be taken back.
  test.each([
    ['ios-xe', 'ip route 203.0.113.10 255.255.255.255 Null0', 'ipv6 route 2001:db8::1/128 Null0'],
    [
      'ios-xr',
      'router static address-family ipv4 unicast 203.0.113.10/32 Null0',
      'router static address-family ipv6 unicast 2001:db8::1/128 Null0',
    ],
    [
      'junos',
      'set routing-options static route 203.0.113.10/32 discard',
      'set routing-options rib inet6.0 static route 2001:db8::1/128 discard',
    ],
    ['eos', 'ip route 203.0.113.10/32 Null0', 'ipv6 route 2001:db8::1/128 Null0'],
    [
      'routeros',
      '/ip/route/add dst-address=203.0.113.10/32 blackhole comment=probectl-drop',
      '/ipv6/route/add dst-address=2001:db8::1/128 blackhole comment=probectl-drop',
    ],
    ['fortios', 'set dst 203.0.113.10 255.255.255.255', 'set dst 2001:db8::1/128'],
    [
      'linux',
      'sudo ip route add blackhole 203.0.113.10/32',
      'sudo ip -6 route add blackhole 2001:db8::1/128',
    ],
  ] as [Vendor, string, string][])('%s drops one address', (vendor, v4, v6) => {
    expect(dropCommands(vendor, '203.0.113.10/32').drop).toContain(v4)
    expect(dropCommands(vendor, '2001:db8::1/128').drop).toContain(v6)
    expect(dropCommands(vendor, '203.0.113.10/32').undo.join('\n')).toMatch(/no |del|remove/)
  })

  test('a block keeps its mask, and every vendor is offered', () => {
    expect(dropCommands('ios-xe', '198.51.100.64/26').drop).toContain(
      'ip route 198.51.100.64 255.255.255.192 Null0',
    )
    expect(Object.keys(VENDORS)).toHaveLength(7)
  })
})

describe('rules about traffic in the console', () => {
  let rules: Record<string, unknown>[]
  let sent: { method: string; path: string; body?: Record<string, unknown> }[]
  let refuse: boolean
  let detected: boolean

  const rule = {
    id: 'r1',
    tenant_id: 't',
    name: 'Attack on 203.0.113.0/24',
    enabled: true,
    metric: 'probectl_explorer_query_condition',
    type: 'threshold',
    comparison: 'gte',
    threshold: 1,
    severity: 'critical',
    channels: [{ type: 'saved', channel_id: 'c1' }],
    created_at: at,
    updated_at: at,
  }

  beforeEach(() => {
    ;[rules, sent, refuse, detected] = [[rule], [], false, false]
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const { pathname: path } = new URL(String(input), 'http://t.invalid')
        const method = init?.method ?? 'GET'
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined
        if (method !== 'GET') sent.push({ method, path, body })
        if (path === '/v1/explorer/query') {
          const by = body.flow.group_by as string[]
          return jsonResponse({
            flow: by.length
              ? { rows: [{ group: { dst_addr: '203.0.113.7' }, metrics: { b: '7500000000' } }] }
              : {
                  total_series: [{ ts: at, duration_seconds: '300', metrics: { b: '750000000' } }],
                },
          })
        }
        if (path.endsWith('/ddos-assessment'))
          return jsonResponse({
            after: { from: at, to: '2026-12-23T00:16:00Z', bytes: '1500000000', packets: '1' },
            before: {},
            ...(detected ? { detection: { class: 'volumetric_pressure' } } : {}),
          })
        if (path === '/v1/explorer/flow-views')
          return jsonResponse({ id: 'v2', version: '1', definition: body.definition }, 201)
        if (path.startsWith('/v1/explorer/flow-views/')) return new Response(null, { status: 204 })
        if (path.endsWith('/query-source'))
          return jsonResponse({
            rule_id: 'r1',
            rule_updated_at: at,
            configured: true,
            stale_revision: false,
            source: {
              view_id: 'v1',
              view_version: '1',
              every_seconds: 60,
              condition: {
                mode: 'ddos_assessment',
                ddos: attackCondition('1', { prefix: '203.0.113.0/24', mbps: 500 }),
              },
            },
          })
        if (path === '/v1/alerts' && method === 'POST') {
          if (refuse)
            return jsonResponse({ error: { code: 'validation', message: 'no such view' } }, 422)
          return jsonResponse({ ...rule, ...body, id: 'r2' }, 201)
        }
        if (path === '/v1/alerts') return jsonResponse({ items: rules })
        if (path === '/v1/alerts/r1')
          return method === 'DELETE' ? new Response(null, { status: 204 }) : jsonResponse(rule)
        if (path === '/v1/flow-senders') return jsonResponse({ items: senders })
        if (path === '/v1/alerts/active')
          return jsonResponse({ items: [], evaluator_running: true })
        if (path === '/v1/notification-channels')
          return jsonResponse({
            email_ready: true,
            items: [
              {
                id: 'c1',
                name: 'NOC',
                type: 'slack',
                to: 'hooks.example',
                recipients: [],
                used_by: [],
                incidents: 'none',
                has_secret: false,
                summary: 'none',
                summary_hour: 8,
                summary_time_zone: 'UTC',
                created_at: at,
                updated_at: at,
              },
            ],
          })
        return jsonResponse({ error: { code: 'not_found', message: `no ${path}` } }, 404)
      }),
    )
  })
  afterEach(() => vi.unstubAllGlobals())

  const permissions = ['alert.read', 'alert.write', 'flow.read', 'ai.query', 'threat.read']
  const open = (granted = permissions) =>
    renderApp('/security', { me: { tenant_id: 't', permissions: granted } })

  test('shows how each protected network looks right now', async () => {
    open()
    const table = await screen.findByRole('table', { name: 'Attack detection' })
    const row = await within(table).findByRole('row', { name: /203\.0\.113\.0\/24/ })
    await waitFor(() => expect(row).toHaveTextContent('200 Mbps'))
    expect(row).toHaveTextContent('normal')
    expect(row).toHaveTextContent('500 Mbps')
    expect(row).toHaveTextContent('NOC')
    expect(screen.queryByText(/an attack shows only on this page/)).toBeNull()
  })

  test('says that nobody hears of an attack on a network without a channel', async () => {
    rules = [{ ...rule, channels: [] }]
    open()
    expect(await screen.findByText(/an attack shows only on this page/)).toBeInTheDocument()
  })

  test('protects a network: the view and the rule go together', async () => {
    const user = userEvent.setup()
    rules = []
    open()
    expect(await screen.findByText('No network is protected yet')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Protect a network' }))
    const dialog = await screen.findByRole('dialog', { name: 'Protect a network' })
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(within(dialog).getByText(/Enter a network such as/)).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Your network'), '198.51.100.0/24')
    expect(await within(dialog).findByText(/busiest five minutes.*20 Mbps/)).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText(/^An attack is more than, in Mbps/), '100')
    await user.click(within(dialog).getByRole('checkbox', { name: 'NOC Slack' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const created = sent.find((each) => each.path === '/v1/alerts')
    expect(created?.body).toMatchObject({
      name: 'Attack on 198.51.100.0/24',
      severity: 'critical',
      channels: [{ type: 'saved', channel_id: 'c1' }],
      query_source: {
        view_id: 'v2',
        every_seconds: 60,
        condition: {
          mode: 'ddos_assessment',
          ddos: {
            prefix: '198.51.100.0/24',
            reference_mode: 'fixed_limit',
            bytes_floor: '750000000',
          },
        },
      },
    })
  })

  test('takes the view back when the rule is refused', async () => {
    const user = userEvent.setup()
    ;[rules, refuse] = [[], true]
    open()
    await user.click(await screen.findByRole('button', { name: 'Protect a network' }))
    const dialog = await screen.findByRole('dialog', { name: 'Protect a network' })
    await user.type(within(dialog).getByLabelText('Your network'), '198.51.100.7')
    await user.type(within(dialog).getByLabelText(/^An attack is more than, in Mbps/), '100')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByText('no such view')).toBeInTheDocument()
    expect(sent.at(-1)).toMatchObject({ method: 'DELETE', path: '/v1/explorer/flow-views/v2' })
  })

  test('hands over the lines that block an address, and the message to the provider', async () => {
    const user = userEvent.setup()
    detected = true
    open()
    const table = await screen.findByRole('table', { name: 'Attack detection' })
    expect(await within(table).findByText('above the limit')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Actions for 203.0.113.0/24' }))
    await user.click(within(table).getByRole('menuitem', { name: 'Block it on your router' }))
    const dialog = await screen.findByRole('dialog', { name: 'Block it on your router' })
    // The address that receives the most is filled in.
    expect(await within(dialog).findByText(/203\.0\.113\.7 \(200 Mbps\)/)).toBeInTheDocument()
    expect(within(dialog).getByLabelText('Drop everything to it')).toHaveTextContent(
      'ip route 203.0.113.7 255.255.255.255 Null0',
    )
    await user.selectOptions(within(dialog).getByLabelText('Router'), 'junos')
    expect(within(dialog).getByLabelText('Undo it when the attack is over')).toHaveTextContent(
      'delete routing-options static route 203.0.113.7/32',
    )
    expect(within(dialog).getByLabelText('Message for your provider')).toHaveTextContent(
      'against 203.0.113.7/32, about 200 Mbps',
    )
    expect(within(dialog).getByText(/probectl never changes a router/)).toBeInTheDocument()
    expect(sent.filter((each) => !each.path.startsWith('/v1/explorer'))).toEqual([])
  })

  test('tells when a site carries more than a rate', async () => {
    const user = userEvent.setup()
    renderApp('/alerts', { me: { tenant_id: 't', permissions } })
    const table = await screen.findByRole('table', { name: 'Alert rules' })
    expect(await within(table).findByText(/an attack on .*above 500 Mbps/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Create rule' }))
    const chooser = await screen.findByRole('dialog', { name: 'What do you want to watch?' })
    await user.click(within(chooser).getByRole('radio', { name: /traffic goes over a rate/i }))
    await user.click(within(chooser).getByRole('button', { name: 'Continue' }))
    const dialog = await screen.findByRole('dialog', { name: 'Traffic goes over a rate' })
    await user.selectOptions(within(dialog).getByLabelText('Traffic of'), 'a site')
    expect(await within(dialog).findByRole('option', { name: 'HQ' })).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('More than, in Mbps'))
    await user.type(within(dialog).getByLabelText('More than, in Mbps'), '50')
    expect(
      within(dialog).getByText('Left empty, it is called HQ over 50 Mbps.'),
    ).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Name'), 'Head office is full')
    await user.click(within(dialog).getByRole('button', { name: 'Create rule' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const [view, created] = sent.filter((each) => each.method === 'POST')
    // Both routers of the site are added up, over five minutes.
    expect(view.body?.definition).toMatchObject({
      time: { mode: 'lookback', lookback_seconds: 300 },
      plan: {
        filter: { conditions: [{ op: 'in', values: ['198.51.100.1', '198.51.100.2'] }] },
      },
    })
    expect(created.body).toMatchObject({
      name: 'Head office is full',
      severity: 'warning',
      query_source: {
        view_id: 'v2',
        condition: {
          mode: 'threshold',
          metric: 'bytes:total',
          comparison: 'gt',
          threshold: bytesFor(50, 300),
        },
      },
    })
  })

  test('is not there for someone who may not read flow', async () => {
    open(['threat.read', 'alert.read'])
    expect(await screen.findByRole('heading', { name: 'Security' })).toBeInTheDocument()
    expect(screen.queryByText('Attack detection')).toBeNull()
  })
})
