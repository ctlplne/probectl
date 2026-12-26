// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { catchDownloads, readBlob } from './downloads'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

const A = '11111111-aaaa-4aaa-8aaa-111111111111'
const B = '22222222-bbbb-4bbb-8bbb-222222222222'
const T = '33333333-3333-4333-8333-333333333333'
const MIN = 60_000
const now = Date.parse('2026-12-26T17:00:00Z')
/** The line is bad from 15:05 to 15:45, in both directions. */
const bad = [Date.parse('2026-12-26T15:05:00Z'), Date.parse('2026-12-26T15:45:00Z')]
const isBad = (ts: number) => ts >= bad[0] && ts < bad[1]

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now })
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

const line = {
  id: T,
  tenant_id: 't',
  name: 'Office A to office B',
  type: 'agent',
  target: B,
  interval_seconds: 60,
  timeout_seconds: 5,
  params: { measure: 'ping', direction: 'both' },
  enabled: true,
}
const vantages = [
  {
    vantage: `agent:${A}`,
    label: 'probe-a',
    agent_id: A,
    agent_name: 'probe-a',
    direction: 'forward',
    peer_agent_id: B,
    peer_agent_name: 'probe-b',
    has_path: true,
  },
  {
    vantage: `agent:${B}`,
    label: 'probe-b',
    agent_id: B,
    agent_name: 'probe-b',
    direction: 'reverse',
    peer_agent_id: A,
    peer_agent_name: 'probe-a',
    has_path: true,
  },
]

/** What the server knows: one value a minute of each agent, and a round of the path every ten minutes. */
function serve(silent = false) {
  const asked: URL[] = []
  const base = defaultFetch()
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      const url = new URL(String(input), 'https://ui.test')
      if (path === '/v1/tests') return jsonResponse({ items: [line] })
      if (path === `/v1/tests/${T}`) return jsonResponse(line)
      if (path === `/v1/tests/${T}/path/vantages`) return jsonResponse({ items: vantages })
      if (path === `/v1/tests/${T}/path/history`) {
        const [from, to] = ['from', 'to'].map((key) => Date.parse(url.searchParams.get(key) ?? ''))
        const vantage = url.searchParams.get('vantage')
        const far = vantage === `agent:${A}` ? '10.22.0.10' : '10.21.0.10'
        const items = []
        for (let ts = Math.floor(to / (10 * MIN)) * 10 * MIN; ts >= from; ts -= 10 * MIN) {
          const loss = isBad(ts) ? 0.2 : 0
          const hop = (ip: string, ttl: number, lost: number) => ({
            ttl,
            nodes: [
              {
                ip,
                sent: 10,
                received: 10 - lost * 10,
                loss_ratio: lost,
                forwarding_loss_ratio: lost,
                rtt_min_ms: 1,
                rtt_avg_ms: lost ? 130 : 10,
                rtt_max_ms: lost ? 240 : 12,
              },
            ],
          })
          items.push({
            id: `${vantage}-${ts}`,
            observed_at: new Date(ts).toISOString(),
            path: {
              target: B,
              target_ip: far,
              mode: 'icmp',
              vantage,
              destination_reached: true,
              trace_count: 1,
              hops: [hop('10.21.0.1', 1, 0), hop('203.0.113.7', 2, loss), hop(far, 3, loss)],
              links: [],
            },
          })
        }
        return jsonResponse({ items: items.slice(0, Number(url.searchParams.get('limit'))) })
      }
      if (path === '/v1/grafana/api/v1/query_range') {
        asked.push(url)
        const query = url.searchParams.get('query') ?? ''
        const [start, end, step] = ['start', 'end', 'step'].map((key) =>
          Number(url.searchParams.get(key)),
        )
        const value = (ts: number) =>
          query.includes('loss')
            ? isBad(ts)
              ? 0.2
              : 0
            : query.includes('success')
              ? 1
              : isBad(ts)
                ? 130
                : 10
        const values: [number, string][] = []
        for (let ts = start; ts <= end && !silent; ts += step)
          values.push([ts, String(value(ts * 1000))])
        return jsonResponse({
          status: 'success',
          data: {
            result: silent ? [] : [A, B].map((agent_id) => ({ metric: { agent_id }, values })),
          },
        })
      }
      if (path === '/v1/incidents/inc-1')
        return jsonResponse({
          id: 'inc-1',
          tenant_id: 't',
          status: 'resolved',
          severity: 'critical',
          title: 'Connection trouble at probe-b',
          started_at: new Date(bad[0]).toISOString(),
          last_seen_at: new Date(bad[1]).toISOString(),
          resolved_at: new Date(bad[1]).toISOString(),
          signal_count: 1,
          signals: [
            {
              plane: 'network',
              kind: 'alert.firing',
              severity: 'critical',
              title: 'Office A to office B',
              occurred_at: new Date(bad[0]).toISOString(),
              attributes: { test_id: T, agent_id: A },
            },
          ],
        })
      return base(input, init)
    }),
  )
  return asked
}

async function openForm() {
  const user = userEvent.setup()
  renderApp('/targets')
  await user.click(await screen.findByRole('button', { name: 'Actions for Office A to office B' }))
  await user.click(screen.getByRole('menuitem', { name: 'Results for Office A to office B' }))
  await user.click(await screen.findByRole('button', { name: 'Report or spreadsheet' }))
  return { user, form: await screen.findByRole('form', { name: 'Report or spreadsheet' }) }
}

test('one page about a line, that a provider can read without an account', async () => {
  serve()
  const files = catchDownloads()
  const { user, form } = await openForm()
  // It finds by itself when the line was bad.
  expect(
    await within(form).findByText('This is the last time that it was bad.'),
  ).toBeInTheDocument()
  expect(within(form).getByLabelText(/^Bad from/)).toHaveValue('2026-12-26T15:05')
  expect(within(form).getByLabelText(/^Bad until/)).toHaveValue('2026-12-26T15:45')
  await user.type(within(form).getByLabelText('Circuit or ticket number'), 'CIR-4711')
  await user.click(within(form).getByRole('button', { name: 'Download the report' }))
  expect(await within(form).findByText(/The report is on your computer/)).toBeInTheDocument()

  expect(files.map((file) => file.name)).toEqual(['report-Office-A-to-office-B-20261226T1505.html'])
  const html = await readBlob(files[0].blob)
  const page = new DOMParser().parseFromString(html, 'text/html')
  expect(page.querySelector('h1')?.textContent).toBe('Office A to office B')
  const text = page.body.textContent ?? ''
  expect(text).toContain('CIR-4711')
  expect(text).toContain('2026-12-26 15:05 to 15:45 UTC (40 minutes)')
  expect(text).toContain('Between agents, every 60 seconds')
  for (const way of ['Vantage 1 → Vantage 2', 'Vantage 2 → Vantage 1'])
    expect(text).toContain(
      `${way}: A round trip took 130 ms on average, and 130 ms at worst. Before that, 10 ms were usual. ` +
        '20% of the packets were lost on average, and 20% at worst. Before that, no packet was lost.',
    )
  // Where it went wrong, then and before.
  expect(text).toMatch(/Loss starts at 203\.0\.113\.7/)
  expect(page.querySelector('[aria-label="The way before that"]')?.textContent).toMatch(
    /203\.0\.113\.7.*10\/10/,
  )
  expect(page.querySelectorAll('polyline').length).toBeGreaterThan(5)
  // Nothing runs, nothing is fetched, and nothing of the inside goes out.
  expect(page.querySelectorAll('script, a[href], img, form, button')).toHaveLength(0)
  expect(html).toContain("default-src 'none'")
  for (const inside of [A, B, 'probe-a', 'probe-b', '10.21.0.1', '10.22.0.10'])
    expect(html).not.toContain(inside)
})

test('every value as a spreadsheet, by the names that one knows', async () => {
  const asked = serve()
  const files = catchDownloads()
  const { user, form } = await openForm()
  await within(form).findByText('This is the last time that it was bad.')
  asked.length = 0
  await user.click(within(form).getByRole('button', { name: 'Download a spreadsheet' }))
  expect(await within(form).findByText(/The spreadsheet is on your computer/)).toBeInTheDocument()
  expect(asked.map((url) => url.searchParams.get('step'))).toEqual(['60', '60', '60'])
  const rows = (await readBlob(files[0].blob)).replace('\uFEFF', '').trim().split('\r\n')
  expect(files[0].name).toBe('Office-A-to-office-B-20261226T1505.csv')
  expect(rows[0]).toBe(
    'time_utc,measured_by,target,round_trip_ms,packets_lost_percent,worked_percent',
  )
  expect(rows[1]).toBe('2026-12-26 15:05:00,probe-a,probe-b,130,20,100')
  expect(rows[2]).toBe('2026-12-26 15:05:00,probe-b,probe-a,130,20,100')
  expect(rows).toHaveLength(1 + 41 * 2)
})

test('no file is better than an empty one', async () => {
  serve(true)
  const files = catchDownloads()
  const { user, form } = await openForm()
  expect(await within(form).findByText(/It was not bad within the last day/)).toBeInTheDocument()
  await user.click(within(form).getByRole('button', { name: 'Download the report' }))
  expect(await within(form).findByRole('alert')).toHaveTextContent(
    'Nothing was measured in this time',
  )
  expect(files).toHaveLength(0)
})

test('an incident offers the report about its own time', async () => {
  serve()
  const files = catchDownloads()
  const user = userEvent.setup()
  renderApp('/incidents?incident=inc-1')
  await user.click(await screen.findByText(/^More tools/))
  await user.click(screen.getByRole('button', { name: 'Write the report' }))
  const form = await screen.findByRole('form', { name: 'Report or spreadsheet' })
  expect(within(form).getByLabelText(/^Bad from/)).toHaveValue('2026-12-26T15:05')
  expect(within(form).getByLabelText(/^Bad until/)).toHaveValue('2026-12-26T15:45')
  await user.click(within(form).getByRole('checkbox'))
  await user.click(within(form).getByRole('button', { name: 'Download the report' }))
  await waitFor(() => expect(files).toHaveLength(1))
  expect(await readBlob(files[0].blob)).toContain('probe-a → probe-b')
})
