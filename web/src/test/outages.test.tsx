// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import axe from 'axe-core'
import { renderApp } from './renderApp'
import { jsonResponse } from './fetchStub'
import type { OutagesResponse } from '../api/outages'

/** S47a surface: the collective internet-outage view — external events
 * correlated with the tenant's affected tests, vantage detections, feed
 * health/AUP, and the no-global-fleet honesty notes. */

function fixture(): OutagesResponse {
  return {
    outage_running: true,
    feeds_enabled: true,
    scope_resolution: true,
    tested: [
      {
        scope: { kind: 'asn', code: 'AS64500', name: 'Testland Telecom' },
        targets: 2,
        failing: 2,
        reported: 'ioda:bgp:asn:AS64500:1',
      },
      { scope: { kind: 'asn', code: 'AS64501' }, targets: 3, failing: 0 },
    ],
    events_total: 412,
    events: [
      {
        id: 'ioda:bgp:asn:AS64500:1',
        source: 'ioda',
        scope: { kind: 'asn', code: 'AS64500', name: 'Testland Telecom' },
        severity: 'critical',
        confidence: 1,
        title: 'Internet outage: Testland Telecom (AS64500)',
        summary: 'About 82% of its addresses had no public route.',
        start: '2026-06-05T10:00:00Z',
        evidence_url: 'https://ioda.inetintel.cc.gatech.edu/asn/64500',
        ongoing: true,
        tested: true,
        affected_tests: [
          {
            canary_type: 'http',
            target: 'web.testland.example:443',
            failures: 3,
            last_failure: '2026-06-05T10:20:00Z',
          },
        ],
      },
      {
        id: 'cloudflare_radar:ann-1:country:TL',
        source: 'cloudflare_radar',
        scope: { kind: 'country', code: 'TL', name: 'Testland' },
        severity: 'warning',
        confidence: 0.9,
        title: 'Internet outage: Testland (TL)',
        start: '2026-06-05T08:00:00Z',
        end: '2026-06-05T09:00:00Z',
        ongoing: false,
      },
    ],
    vantage_events: [
      {
        id: 'vantage:t1:asn:AS64500:1780689600',
        source: 'vantage',
        scope: { kind: 'asn', code: 'AS64500', name: 'Testland Telecom' },
        severity: 'warning',
        confidence: 0.9,
        title: 'Several of your tests to Testland Telecom (AS64500) fail',
        summary: '2 of the 2 targets you test there failed in the last 15 minutes.',
        start: '2026-06-05T10:05:00Z',
        ongoing: true,
        evidence_stale: true,
      },
    ],
    feeds: [
      {
        name: 'ioda',
        status: 'ok',
        last_success: '2026-06-05T10:30:00Z',
        events: 12,
        license: 'IODA data-usage terms (academic project; attribution requested)',
        attribution: 'IODA, Georgia Institute of Technology',
        commercial_use: 'unknown',
        url: 'https://ioda.inetintel.cc.gatech.edu/',
      },
      {
        name: 'cloudflare_radar',
        status: 'failed',
        last_error: 'status 429',
        events: 0,
        license: 'CC BY-NC 4.0 (non-commercial)',
        attribution: 'Cloudflare Radar',
        commercial_use: 'restricted',
        url: 'https://radar.cloudflare.com/about',
      },
    ],
    coverage_notes: [
      'This page shows what your own tests see and what public outage reports say. probectl has no test points of its own around the world.',
    ],
  }
}

function stubWith(resp: OutagesResponse, on: string[] = ['outages', 'networks']) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input)
    if (url.includes('/v1/outages?')) return jsonResponse(resp)
    if (url.endsWith('/v1/public-data')) {
      const sources = ['networks', 'outages', 'routes', 'route-origins', 'threats']
      return jsonResponse({
        changeable: true,
        items: sources.map((source) => ({
          source,
          on: on.includes(source),
          decided_by: 'console',
          items: 0,
          ...(on.includes(source) ? { status: 'ok' } : {}),
        })),
      })
    }
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

describe('outages / collective internet-outage view (S47a)', () => {
  test('renders external events correlated with affected tests + vantage detections', async () => {
    vi.stubGlobal('fetch', stubWith(fixture()))
    renderApp('/outages')

    // External events with the customer-impact correlation (the exit criterion).
    const events = await screen.findByRole('table', { name: 'Reported outages' })
    expect(within(events).getByText('Testland Telecom')).toBeInTheDocument()
    expect(within(events).getByText(/About 82% of its addresses/)).toBeInTheDocument()
    expect(
      within(events).getByText(/web\.testland\.example:443 \(3 failures\)/),
    ).toBeInTheDocument()
    expect(within(events).getByText('ongoing')).toBeInTheDocument()
    expect(within(events).getByText('ended')).toBeInTheDocument()
    expect(within(events).getByText('critical')).toBeInTheDocument()
    expect(within(events).getByRole('link', { name: 'See it at IODA' })).toHaveAttribute(
      'href',
      'https://ioda.inetintel.cc.gatech.edu/asn/64500',
    )

    // The tenant's own vantage detections render separately.
    const vantage = screen.getByRole('table', { name: 'Outages that your own tests show' })
    expect(within(vantage).getByText(/2 of the 2 targets you test there/)).toBeInTheDocument()
    expect(within(vantage).getByText('evidence stale')).toBeInTheDocument()

    // The answer comes first: a reported outage where the tests go.
    expect(
      screen.getByText('An outage is reported in Testland Telecom, which your tests reach.'),
    ).toBeInTheDocument()
    const reached = screen.getByRole('table', { name: 'Networks that your tests reach' })
    expect(within(reached).getByText('2 of 2 failing')).toBeInTheDocument()
    expect(within(reached).getByText('all working (3)')).toBeInTheDocument()
    expect(within(reached).getByText('no outage reported')).toBeInTheDocument()
    expect(screen.getByText('2 of 412, what you test first.')).toBeInTheDocument()

    // Honesty note is front and center.
    const note = screen.getByRole('note', { name: /coverage notes/i })
    expect(note).toHaveTextContent(/no test points of its own around the world/i)

    // Feed health + AUP provenance (a failed feed is shown honestly).
    const feeds = screen.getByRole('table', { name: /outage feeds/i })
    expect(within(feeds).getByText('ok')).toBeInTheDocument()
    expect(within(feeds).getByText('failed')).toBeInTheDocument()
    expect(within(feeds).getByText(/commercial use: restricted/)).toBeInTheDocument()
    expect(within(feeds).getByText(/Georgia Institute of Technology/)).toBeInTheDocument()
  })

  test.each([
    [0, 'Your tests work, and no outage is reported in the networks they reach.'],
    [1, /Tests to Testland Telecom fail, and no outage is reported there/],
  ])('says whose trouble it is with %s failing targets', async (failing, verdict) => {
    const scope = { kind: 'asn' as const, code: 'AS64500', name: 'Testland Telecom' }
    vi.stubGlobal(
      'fetch',
      stubWith({
        ...fixture(),
        tested: [{ scope, targets: 2, failing }],
        events: [],
        vantage_events: [],
      }),
    )
    renderApp('/outages')
    expect(await screen.findByText(verdict)).toBeInTheDocument()
  })

  test('finds a provider by name, among what is going on or among the last two days', async () => {
    const user = userEvent.setup()
    const fetched = stubWith({ ...fixture(), events: [], events_total: 0 })
    vi.stubGlobal('fetch', fetched)
    renderApp('/outages')
    await user.type(await screen.findByLabelText('Find a provider, network or country'), 'cloud')
    expect(await screen.findByText('No reported outage matches')).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Show'), 'the last two days')
    const asked = () => vi.mocked(fetched).mock.calls.map(([url]) => String(url))
    await waitFor(() =>
      expect(asked()).toContainEqual(
        expect.stringMatching(/\/v1\/outages\?ongoing=false&limit=50&q=cloud$/),
      ),
    )
    expect(asked()).toContainEqual(expect.stringMatching(/\/v1\/outages\?ongoing=true&limit=50$/))
  })

  test('says what to do when no test reaches a public network', async () => {
    vi.stubGlobal('fetch', stubWith({ ...fixture(), tested: [], events: [], vantage_events: [] }))
    renderApp('/outages')
    expect(
      await screen.findByText('Your tests do not reach a public network yet'),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add a test' })).toBeInTheDocument()
  })

  test('honesty: unwired engine renders as not wired', async () => {
    vi.stubGlobal('fetch', stubWith({ outage_running: false }))
    renderApp('/outages')
    expect(await screen.findByText(/outage view not wired/i)).toBeInTheDocument()
  })

  // What is off can be turned on right here, and says what it would send out first.
  test.each([
    { feeds: false, scope: false },
    { feeds: false, scope: true },
    { feeds: true, scope: false },
    { feeds: true, scope: true },
  ])('offers what is off: feeds=$feeds scope=$scope', async ({ feeds, scope }) => {
    const on = [...(feeds ? ['outages'] : []), ...(scope ? ['networks'] : [])]
    vi.stubGlobal(
      'fetch',
      stubWith(
        {
          outage_running: true,
          feeds_enabled: feeds,
          scope_resolution: scope,
          events: [],
          vantage_events: [],
        },
        on,
      ),
    )
    renderApp('/outages', {
      me: { permissions: ['metrics.read', 'governance.read', 'governance.write'] },
    })
    if (feeds) {
      expect(await screen.findByText('Quiet · producer is ready')).toBeInTheDocument()
    }
    for (const [name, off] of [
      ['Internet outages', !feeds],
      ['Names of networks', !scope],
    ] as const) {
      if (off) {
        expect(await screen.findByRole('button', { name: `Turn on: ${name}` })).toBeEnabled()
      } else {
        expect(screen.queryByRole('button', { name: `Turn on: ${name}` })).toBeNull()
      }
    }
    if (!scope) expect(screen.getByText(/as a DNS question to Team Cymru/)).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(/PROBECTL_/)
  })

  test('a11y: the outages page passes the axe baseline', async () => {
    vi.stubGlobal('fetch', stubWith(fixture()))
    const { container } = renderApp('/outages')
    await screen.findByRole('table', { name: 'Reported outages' })
    const results = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    })
    expect(results.violations).toEqual([])
  })
})
