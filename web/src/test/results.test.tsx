// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi, beforeEach } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'
import { assertNoDoublePrefix, jsonResponse, pathOf } from './fetchStub'
import type { LatestResult } from '../api/results'

/** Per-type fixtures (the sprint contract: every shipped type renders its
 *  result shape first-class — DNS breakdown, HTTP waterfall, latency/loss). */
function resultFixtures(): LatestResult[] {
  const at = '2026-06-04T12:00:00Z'
  return [
    {
      agent_id: 'a1',
      type: 'http',
      target: 'https://app.acme.example',
      success: true,
      observed_at: at,
      metrics: {
        'http.dns.ms': 20,
        'http.connect.ms': 30,
        'http.tls.ms': 50,
        'http.ttfb.ms': 200,
        'http.total.ms': 450,
        'http.status': 200,
        'http.throughput.kbps': 1800,
        'http.content.bytes': 102400,
        'http.tls.cert_expiry_days': 42,
      },
    },
    {
      agent_id: 'a1',
      type: 'browser',
      target: 'https://shop.acme.example/login',
      success: true,
      observed_at: at,
      metrics: {
        'transaction.total_ms': 735,
        'transaction.steps': 3,
        'transaction.resources': 4,
        'transaction.failed_steps': 0,
        'transaction.step.0.duration_ms': 120,
        'transaction.step.1.duration_ms': 42,
        'transaction.step.2.duration_ms': 5,
      },
      attributes: {
        'browser.script': 'checkout',
        'browser.step_count': '3',
        'browser.step.0.name': 'open login',
        'browser.step.0.action': 'goto',
        'browser.step.0.success': 'true',
        'browser.step.1.name': 'welcome',
        'browser.step.1.action': 'assert_text',
        'browser.step.1.success': 'true',
        'browser.step.2.name': 'status',
        'browser.step.2.action': 'assert_status',
        'browser.step.2.success': 'true',
      },
    },
    {
      agent_id: 'a1',
      type: 'dns',
      target: 'acme.example',
      success: true,
      observed_at: at,
      metrics: { 'dns.query.ms': 12.5, 'dns.answers': 2, 'dns.dnssec.secure': 1 },
      attributes: {
        'probectl.dns.rcode': 'NOERROR',
        'probectl.dns.answer': '203.0.113.10, 203.0.113.11',
        'probectl.dns.server': '192.0.2.53:53',
        'probectl.dns.transport': 'udp',
        'probectl.dns.qtype': 'A',
      },
    },
    {
      agent_id: 'a1',
      type: 'icmp',
      target: '10.0.0.7',
      success: true,
      observed_at: at,
      metrics: {
        'loss.ratio': 0.1,
        'packets.sent': 10,
        'packets.received': 9,
        'rtt.min.ms': 8.1,
        'rtt.avg.ms': 12.4,
        'rtt.max.ms': 30.2,
        'rtt.stddev.ms': 4.4,
        'jitter.ms': 3.1,
      },
    },
    {
      agent_id: 'a1',
      type: 'tcp',
      target: 'db.acme.example:5432',
      success: true,
      observed_at: at,
      metrics: {
        'loss.ratio': 0,
        'packets.sent': 5,
        'packets.received': 5,
        'connect.min.ms': 1.2,
        'connect.avg.ms': 1.9,
        'connect.max.ms': 3.4,
        'connect.stddev.ms': 0.7,
        'jitter.ms': 0.4,
      },
    },
    {
      agent_id: 'a1',
      type: 'udp',
      target: 'echo.acme.example:9999',
      success: false,
      error: 'timeout waiting for echo',
      observed_at: at,
      metrics: { 'loss.ratio': 1, 'packets.sent': 5, 'packets.received': 0 },
    },
    {
      agent_id: 'a1',
      type: 'voice',
      target: 'pbx.acme.example:5004',
      success: true,
      observed_at: at,
      metrics: {
        'voice.mos': 3.1,
        'voice.r_factor': 61.4,
        'voice.jitter.ms': 12.42,
        'voice.one_way.ms': 96.5,
        'voice.loss.pct': 8.5,
        'loss.ratio': 0.085,
        'packets.sent': 150,
        'packets.received': 137,
        'rtt.avg.ms': 64.2,
        'rtt.min.ms': 50.1,
        'rtt.max.ms': 110.4,
        'rtt.stddev.ms': 9.9,
        'jitter.ms': 8.8,
      },
      attributes: {
        'voice.codec': 'g711',
        'voice.model': 'itu-t-g107-e-model-simplified',
        'voice.one_way_estimate': 'rtt/2 + codec + jitter buffer',
      },
    },
  ]
}

const testsList = [
  {
    id: 't1',
    name: 'app http',
    type: 'http',
    target: 'https://app.acme.example',
    interval_seconds: 30,
    timeout_seconds: 5,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't2',
    name: 'checkout browser',
    type: 'browser',
    target: 'https://shop.acme.example/login',
    interval_seconds: 30,
    timeout_seconds: 5,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't3',
    name: 'apex dns',
    type: 'dns',
    target: 'acme.example',
    interval_seconds: 30,
    timeout_seconds: 5,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't4',
    name: 'core ping',
    type: 'icmp',
    target: '10.0.0.7',
    interval_seconds: 30,
    timeout_seconds: 5,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't5',
    name: 'db tcp',
    type: 'tcp',
    target: 'db.acme.example:5432',
    interval_seconds: 30,
    timeout_seconds: 5,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't6',
    name: 'udp echo',
    type: 'udp',
    target: 'echo.acme.example:9999',
    interval_seconds: 30,
    timeout_seconds: 5,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't7',
    name: 'voip probe',
    type: 'voice',
    target: 'pbx.acme.example:5004',
    interval_seconds: 60,
    timeout_seconds: 5,
    params: { codec: 'g711' },
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 't8',
    name: 'phone server',
    type: 'sip',
    target: 'pbx.acme.example',
    interval_seconds: 60,
    timeout_seconds: 3,
    params: {},
    enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  },
  // Its target is an agent; its results name the address that was called.
  {
    id: 't-call',
    tenant_id: 't',
    name: 'call to branch',
    type: 'agent',
    target: '22222222-2222-4222-8222-222222222222',
    interval_seconds: 60,
    timeout_seconds: 3,
    params: { source_agents: '11111111-1111-4111-8111-111111111111', measure: 'voice' },
    enabled: true,
    created_at: '',
    updated_at: '',
  },
]

function resultsBackend(
  items: LatestResult[],
  tagContext?: (init?: RequestInit) => Response | Promise<Response>,
) {
  const state = { requests: [] as string[] }
  const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    assertNoDoublePrefix(input)
    const path = pathOf(input)
    state.requests.push(`${init?.method ?? 'GET'} ${url}`)
    if (path === '/v1/results/latest') return jsonResponse({ items, collector_running: true })
    if (path === '/v1/tags/tests/resolve' && tagContext) return tagContext(init)
    if (path === '/v1/tests') return jsonResponse({ items: testsList })
    if (path === '/v1/agents') return jsonResponse({ items: [] })
    if (path === '/v1/ai/discover') return jsonResponse({ proposals: [] })
    return jsonResponse({ items: [] })
  }) as unknown as typeof fetch
  return { state, fetcher }
}

async function openResults(name: string) {
  const table = await screen.findByRole('table', { name: 'Synthetic tests' })
  await within(table).findByText(name)
  const row = within(table)
    .getAllByRole('row')
    .find((candidate) => within(candidate).queryByText(name))
  await userEvent.click(within(row!).getByRole('button', { name: `Actions for ${name}` }))
  await userEvent.click(screen.getByRole('menuitem', { name: `Results for ${name}` }))
  return screen.findByRole('dialog')
}

describe('synthetic result views (S-FE5)', () => {
  beforeEach(() => vi.restoreAllMocks())

  test('current test tags use exact result IDs, full values and clear on refusal', async () => {
    const fixtures = resultFixtures()
    fixtures[0].attributes = { 'probectl.test.id': 't1' }
    let denied = false
    const value = '🌐'.repeat(24000)
    const inputs: unknown[] = []
    const { fetcher } = resultsBackend(fixtures, (init) => {
      inputs.push(JSON.parse(String(init?.body)))
      expect(init?.method).toBe('POST')
      if (denied) return jsonResponse({ error: { code: 'forbidden' } }, 403)
      return jsonResponse({
        tag_revision: '9007199254740993',
        as_of: '2026-11-03T00:00:00Z',
        items: [
          {
            target_kind: 'test',
            target_id: 't1',
            context_id: 'owned-context',
            tag_revision: '9007199254740993',
            as_of: '2026-11-03T00:00:00Z',
            items: [{ tag_id: 'customer', key: 'customer', value, source: 'rule' }],
          },
        ],
      })
    })
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets', { me: { permissions: ['test.read', 'tags.read'] } })
    const dialog = await openResults('app http')
    await userEvent.click(
      within(dialog).getByRole('button', { name: 'Show the tags of these tests' }),
    )
    expect(await within(dialog).findByText('9007199254740993')).toBeDefined()
    const fullValue = within(dialog).getByText(value)
    expect(fullValue.getAttribute('data-tag-value-full')).not.toBeNull()
    // The list asks once for the tags of its own tests; the results ask for exactly what they name.
    const listed = (inputs[0] as { test_ids: string[] }).test_ids
    expect(listed.length).toBeGreaterThan(1)
    expect(inputs).toEqual([{ test_ids: listed }, { test_ids: ['t1'] }])
    expect(await axe(dialog)).toHaveNoViolations()
    denied = true
    await userEvent.click(within(dialog).getByRole('button', { name: 'Read the tags again' }))
    expect(
      await within(dialog).findByText(/Current test tag context could not be loaded/),
    ).toBeDefined()
    expect(within(dialog).queryByText(value)).toBeNull()
    expect(within(dialog).queryByText('9007199254740993')).toBeNull()
  })

  test('legacy result target matches never acquire test tag identity', async () => {
    const { fetcher, state } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets', { me: { permissions: ['test.read', 'tags.read'] } })
    const dialog = await openResults('app http')
    expect(
      within(dialog).queryByRole('button', { name: 'Show the tags of these tests' }),
    ).toBeNull()
    // Only the list has asked, for its own tests by their ID.
    expect(
      state.requests.filter((request) => request.includes('/tags/tests/resolve')),
    ).toHaveLength(1)
  })

  test('a result test ID alone does not grant tag disclosure', async () => {
    const fixtures = resultFixtures()
    fixtures[0].attributes = { 'probectl.test.id': 't1' }
    const { fetcher, state } = resultsBackend(fixtures)
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets', { me: { permissions: ['test.read'] } })
    const dialog = await openResults('app http')
    expect(
      within(dialog).queryByRole('button', { name: 'Show the tags of these tests' }),
    ).toBeNull()
    expect(state.requests.some((request) => request.includes('/tags/tests/resolve'))).toBe(false)
  })

  test('HTTP renders the dns/connect/tls/ttfb waterfall + status/throughput', async () => {
    const { fetcher } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('app http')

    const wf = within(dialog).getByLabelText('HTTP timing waterfall')
    for (const phase of ['DNS', 'Connect', 'TLS', 'TTFB']) {
      expect(within(wf).getByText(phase)).toBeDefined()
    }
    expect(within(wf).getByText('20 ms')).toBeDefined()
    expect(within(wf).getByText('200 ms')).toBeDefined()
    expect(within(dialog).getByText(/450 ms · HTTP 200/)).toBeDefined()
    expect(within(dialog).getByText(/1,800 kbps/)).toBeDefined()
    expect(within(dialog).getByText(/42 days/)).toBeDefined()
    // a11y: the open result dialog passes axe.
    expect(await axe(dialog)).toHaveNoViolations()
  })

  test.each(['current', 'historical', 'conflicting'])(
    'DNS renders %s resolution attributes (rcode, answers, resolver, DNSSEC)',
    async (shape) => {
      const fixtures = resultFixtures()
      const dns = fixtures.find((result) => result.type === 'dns')!
      if (shape === 'historical') {
        dns.attributes = Object.fromEntries(
          Object.entries(dns.attributes!).map(([key, value]) => [
            key.replace('probectl.', ''),
            value,
          ]),
        )
      } else if (shape === 'conflicting') {
        dns.attributes = { ...dns.attributes, 'dns.rcode': 'SERVFAIL', 'dns.server': 'obsolete' }
      }
      const { fetcher } = resultsBackend(fixtures)
      vi.stubGlobal('fetch', fetcher)
      renderApp('/targets')
      const dialog = await openResults('apex dns')

      expect(within(dialog).getByText(/12\.5 ms · 2 answers · NOERROR/)).toBeDefined()
      expect(within(dialog).getByText('203.0.113.10, 203.0.113.11')).toBeDefined()
      expect(within(dialog).getByText(/192\.0\.2\.53:53 via udp · A/)).toBeDefined()
      expect(within(dialog).getByText('validated')).toBeDefined()
      expect(within(dialog).queryByText(/SERVFAIL|obsolete/)).toBeNull()
      expect(await axe(dialog)).toHaveNoViolations()
    },
  )

  test('browser renders transaction steps with timings (F15)', async () => {
    const { fetcher } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('checkout browser')

    expect(within(dialog).getByText(/checkout · 735 ms/)).toBeDefined()
    expect(within(dialog).getByText(/4 resources · 0 failed steps/)).toBeDefined()
    const table = within(dialog).getByRole('table', { name: /browser transaction steps/i })
    expect(within(table).getByText('open login')).toBeDefined()
    expect(within(table).getByText('welcome')).toBeDefined()
    expect(within(table).getByText('assert_text')).toBeDefined()
    expect(within(table).getByText('42 ms')).toBeDefined()
    expect(await axe(dialog)).toHaveNoViolations()
  })

  test('API results match their own test ID when the agent publishes only an origin', async () => {
    const owned = resultFixtures().find((result) => result.type === 'browser')!
    owned.target = 'https://shop.acme.example:443'
    owned.attributes = {
      ...owned.attributes,
      'probectl.test.id': 't2',
      'browser.transaction_kind': 'api',
    }
    const sibling: LatestResult = {
      ...owned,
      agent_id: 'other-agent',
      target: 'https://shop.acme.example/login',
      attributes: { ...owned.attributes, 'probectl.test.id': 'same-origin-other-test' },
    }
    const { fetcher } = resultsBackend([owned, sibling])
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('checkout browser')

    expect(within(dialog).getByText(/checkout · 735 ms/)).toBeDefined()
    expect(within(dialog).queryByText(/other-agent/)).not.toBeInTheDocument()
  })

  test('ICMP/TCP/UDP render latency families + loss consistently', async () => {
    const { fetcher } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')

    let dialog = await openResults('core ping')
    expect(within(dialog).getByText('10%')).toBeDefined() // loss badge
    expect(within(dialog).getByText(/9\/10 received/)).toBeDefined()
    expect(within(dialog).getByText(/min 8\.1 ms · avg 12\.4 ms · max 30\.2 ms/)).toBeDefined()
    expect(within(dialog).getByText(/3\.1 ms/)).toBeDefined() // jitter
    await userEvent.click(within(dialog).getByRole('button', { name: /close/i }))

    dialog = await openResults('db tcp')
    expect(within(dialog).getByText('Connect')).toBeDefined() // the tcp family label
    expect(within(dialog).getByText(/min 1\.2 ms · avg 1\.9 ms/)).toBeDefined()
    await userEvent.click(within(dialog).getByRole('button', { name: /close/i }))

    dialog = await openResults('udp echo')
    expect(within(dialog).getByText('failed')).toBeDefined()
    expect(within(dialog).getByText('timeout waiting for echo')).toBeDefined()
    expect(within(dialog).getByText('100%')).toBeDefined()
  })

  test('voice renders MOS (E-model) + jitter/loss with the model named (S47c)', async () => {
    const { fetcher } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('voip probe')

    // First in a word how it would sound, with the score…
    expect(within(dialog).getByText('poor')).toBeVisible()
    expect(within(dialog).getByText(/3\.1 out of 5 \(MOS\)/)).toBeVisible()
    // …then loss, jitter and delay…
    expect(within(dialog).getByText('137 of 150 came back, 8.5% lost')).toBeVisible()
    expect(within(dialog).getByText('12.4 ms')).toBeVisible()
    expect(
      within(dialog).getByText(
        /^96\.5 ms from mouth to ear: 32\.1 ms on the way and 64\.4 ms in the phones, .*64\.2 ms there and back\.$/,
      ),
    ).toBeVisible()
    // …and the model honesty: a computed score, never a measured one.
    await userEvent.click(within(dialog).getByText('How the score is made'))
    expect(within(dialog).getByText('61.4')).toBeVisible()
    expect(within(dialog).getByText('g711')).toBeVisible()
    expect(within(dialog).getByText('itu-t-g107-e-model-simplified')).toBeVisible()
    expect(await axe(dialog)).toHaveNoViolations()
  })

  test('a phone server that refuses strangers is alive, and one that is out of order is not', async () => {
    const answer = (over: Record<string, unknown>, attributes: Record<string, string>) => ({
      agent_id: 'a1',
      type: 'sip',
      target: 'pbx.acme.example',
      success: true,
      observed_at: resultFixtures()[0].observed_at,
      metrics: {
        'packets.sent': 3,
        'packets.received': 2,
        'rtt.avg.ms': 12.3,
        'loss.ratio': 1 / 3,
      },
      ...over,
      attributes: {
        'server.address': 'pbx.acme.example',
        'server.port': '5060',
        'probectl.sip.transport': 'udp',
        ...attributes,
      },
    })
    const refuses = { 'probectl.sip.status_code': '401', 'probectl.sip.reason': 'Unauthorized' }
    const { fetcher } = resultsBackend([
      answer({}, { ...refuses, 'probectl.sip.server': 'Example PBX 7.1' }),
      answer(
        {
          agent_id: 'a2',
          success: false,
          error: 'the phone server answers 503 Service Unavailable',
          metrics: { 'packets.sent': 1, 'http.tls.cert_expiry_days': 1 },
        },
        { 'probectl.sip.status_code': '503', 'probectl.sip.reason': 'Service Unavailable' },
      ),
    ])
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('phone server')

    expect(within(dialog).getByText('401 Unauthorized')).toBeInTheDocument()
    expect(within(dialog).getAllByText(/says this to everyone it does not know/)).toHaveLength(1)
    expect(within(dialog).getByText('12.3 ms on average, 2 of 3 times')).toBeInTheDocument()
    expect(
      within(dialog).getAllByText('pbx.acme.example, port 5060 over UDP').length,
    ).toBeGreaterThan(0)
    expect(within(dialog).getByText('Example PBX 7.1')).toBeInTheDocument()
    expect(within(dialog).getByText('503 Service Unavailable')).toBeInTheDocument()
    expect(within(dialog).getByText('good for 1 more day')).toBeInTheDocument()
    expect(await axe(dialog)).toHaveNoViolations()
  })

  test('a test between agents shows its results, whatever address they name', async () => {
    const voice = resultFixtures().find((r) => r.type === 'voice')!
    const own = { ...voice, target: '10.20.0.7', attributes: { 'probectl.test.id': 't-call' } }
    const other = { ...own, agent_id: 'a9', attributes: { 'probectl.test.id': 'another' } }
    const { fetcher } = resultsBackend([own, other])
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('call to branch')
    expect(within(dialog).getByLabelText('Show')).toHaveDisplayValue('How a call would sound')
    expect(within(dialog).getAllByText('It would sound')).toHaveLength(1)
  })

  test('silent voice shows measured total loss without inventing quality or delay', async () => {
    const items = resultFixtures()
    const voice = items.find((r) => r.type === 'voice')!
    voice.success = false
    voice.error = 'nothing came back from pbx:5004 (150 packets sent)'
    voice.metrics = { 'loss.ratio': 1, 'packets.sent': 50, 'packets.received': 0 }
    const { fetcher } = resultsBackend(items)
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('voip probe')

    expect(within(dialog).getByText('0 of 50 came back, 100% lost')).toBeVisible()
    expect(
      within(dialog).getByText('— (nothing came back, so there is nothing to score)'),
    ).toBeDefined()
    expect(within(dialog).queryByText(/R-factor|out of 5|mouth to ear/)).toBeNull()
    expect(await axe(dialog)).toHaveNoViolations()
  })

  test.each([
    ['image/png', 'tenant/qa-red/browser/failure.png'],
    ['text/html', 'tenant/qa-red/browser/failure.html'],
    ['text/html', 'https://untrusted.example/artifact'],
  ])(
    'browser failure exposes its stored %s reference as text, never a remote link',
    async (type, key) => {
      const items = resultFixtures()
      const browser = items.find((r) => r.type === 'browser')!
      browser.success = false
      browser.attributes = {
        ...browser.attributes,
        'browser.screenshot.key': key,
        'browser.screenshot.content_type': type,
      }
      const { fetcher } = resultsBackend(items)
      vi.stubGlobal('fetch', fetcher)
      renderApp('/targets')
      const dialog = await openResults('checkout browser')
      expect(within(dialog).getByText('Stored failure artifact')).toBeDefined()
      expect(within(dialog).getByText(key)).toBeDefined()
      expect(within(dialog).getByText(type)).toBeDefined()
      expect(
        within(dialog).getByText(/Ask your storage operator to retrieve this reference/),
      ).toBeDefined()
      expect(
        within(dialog)
          .getAllByRole('link')
          .map((link) => link.textContent),
      ).toEqual(['See the path that it takes'])
      expect(within(dialog).queryByRole('img')).toBeNull()
      expect(await axe(dialog)).toHaveNoViolations()
    },
  )

  test('consistency: no view ever renders raw JSON', async () => {
    const { fetcher } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    for (const name of ['app http', 'checkout browser', 'apex dns', 'core ping', 'voip probe']) {
      const dialog = await openResults(name)
      expect(dialog.textContent).not.toMatch(/[{}"]/) // no JSON braces/quotes leak
      await userEvent.click(within(dialog).getByRole('button', { name: /close/i }))
    }
  })

  test('tenant scoping: renders exactly the tenant-scoped API items, no tenant params sent', async () => {
    const { state, fetcher } = resultsBackend(resultFixtures())
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('app http')
    expect(within(dialog).getByText('a1')).toBeVisible()
    expect(state.requests.every((r) => !r.includes('tenant'))).toBe(true)
  })

  test('exact test identity prevents same-target evidence from crossing test definitions', async () => {
    const at = '2026-06-04T12:00:00Z'
    const { fetcher } = resultsBackend([
      {
        agent_id: 'a1',
        type: 'icmp',
        target: '10.0.0.7',
        success: false,
        error: 'belongs to another test',
        observed_at: at,
        attributes: { 'probectl.test.id': 'another-test' },
      },
      {
        agent_id: 'a1',
        type: 'icmp',
        target: '10.0.0.7',
        success: true,
        observed_at: at,
        attributes: { 'probectl.test.id': 't4' },
        metrics: { 'loss.ratio': 0, 'packets.sent': 2, 'packets.received': 2 },
      },
    ])
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')

    const dialog = await openResults('core ping')

    expect(within(dialog).getByText('a1')).toBeVisible()
    expect(within(dialog).queryByText(/belongs to another test/i)).not.toBeInTheDocument()
  })

  test('says since when a test works and what is usual, and keeps the list current', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      let asked = 0
      const [http] = testsList
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL) => {
          if (pathOf(input) !== '/v1/tests') return jsonResponse({ items: [] })
          asked += 1
          const health =
            asked === 1
              ? { state: 'no_data', agents_reporting: 0, agents_failing: 0, recent: [] }
              : {
                  state: 'passing',
                  agents_reporting: 1,
                  agents_failing: 0,
                  recent: [],
                  last_run_at: '2026-06-04T12:00:00Z',
                  since: '2026-06-04T10:00:00Z',
                  since_exact: true,
                  usual_low_ms: 0.4,
                  usual_high_ms: 120.4,
                }
          return jsonResponse({ items: [{ ...http, health }] })
        }) as unknown as typeof fetch,
      )
      renderApp('/targets')
      const table = await screen.findByRole('table', { name: 'Synthetic tests' })
      expect(await within(table).findByText('No results yet')).toBeVisible()
      await vi.advanceTimersByTimeAsync(15_000)
      expect(await within(table).findByText('Passing')).toBeVisible()
    } finally {
      vi.useRealTimers()
    }
    const dialog = await openResults('app http')
    expect(
      within(dialog).getByText(
        /It has worked without a break since .*\. It usually takes 0\.4 ms to 120 ms\./,
      ),
    ).toBeVisible()
  })

  test('empty latest cache does not claim a test has never run', async () => {
    const { fetcher } = resultsBackend([])
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('app http')

    expect(within(dialog).getByText('The newest answer is still to come')).toBeInTheDocument()
    expect(
      within(dialog).getByText(/for a new test as after a restart of the server/),
    ).toBeInTheDocument()
    expect(within(dialog).getByText(/after the next run/)).toBeInTheDocument()
    expect(within(dialog).queryByText(/never run/)).not.toBeInTheDocument()
  })

  test('no results yet / collector-off are stated, not guessed', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      assertNoDoublePrefix(input)
      const path = pathOf(input)
      if (path === '/v1/results/latest')
        return jsonResponse({ items: [], collector_running: false })
      if (path === '/v1/tests') return jsonResponse({ items: testsList })
      if (path === '/v1/ai/discover') return jsonResponse({ proposals: [] })
      return jsonResponse({ items: [] })
    }) as unknown as typeof fetch
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')
    const dialog = await openResults('app http')
    expect(within(dialog).getByText('This server does not collect results.')).toBeDefined()
  })

  test('latest-result failure is visible instead of becoming “No results yet”', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      assertNoDoublePrefix(input)
      const path = pathOf(input)
      if (path === '/v1/results/latest') {
        return jsonResponse(
          { error: { code: 'unavailable', message: 'result store unavailable' } },
          500,
        )
      }
      if (path === '/v1/tests') return jsonResponse({ items: testsList })
      if (path === '/v1/ai/discover') return jsonResponse({ proposals: [] })
      return jsonResponse({ items: [] })
    }) as unknown as typeof fetch
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets')

    const dialog = await openResults('app http')

    expect(
      await within(dialog).findByText(
        /could not load the latest results for this test/i,
        undefined,
        { timeout: 3_000 },
      ),
    ).toBeInTheDocument()
    expect(within(dialog).queryByText(/^no results yet$/i)).not.toBeInTheDocument()
  })
})
