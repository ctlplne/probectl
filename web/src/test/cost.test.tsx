// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import axe from 'axe-core'
import { renderApp } from './renderApp'
import { jsonResponse } from './fetchStub'
import { costBillCheck } from './fixtureApi'
import type { CostResponse } from '../api/cost'

/** S44 surface: the FinOps cost summary — showback, chatty pairs, budgets. */

function summaryFixture(): CostResponse {
  return {
    cost_running: true,
    summary: {
      priced: true,
      zones_mapped: true,
      pricing_source: 'public cloud pricing pages (representative list rates)',
      pricing_as_of: '2026-06-01',
      total_bytes: 17 * 2 ** 30,
      total_usd: 0.38,
      by_class: {
        inter_az: { bytes: 10 * 2 ** 30, usd: 0.1 },
        internet_egress: { bytes: 2 * 2 ** 30, usd: 0.18 },
      },
      by_service: {
        checkout: { bytes: 12 * 2 ** 30, usd: 0.38 },
      },
      by_team: {
        payments: { bytes: 12 * 2 ** 30, usd: 0.38 },
        '(unattributed)': { bytes: 5 * 2 ** 30, usd: 0 },
      },
      chatty_pairs: [
        {
          service: 'checkout',
          src_zone: 'us-east-1a',
          dst_zone: 'us-east-1b',
          class: 'inter_az',
          bytes: 10 * 2 ** 30,
          usd: 0.1,
          chatty: true,
        },
        {
          service: 'inventory',
          src_zone: 'us-east-1b',
          dst_zone: 'us-east-1a',
          class: 'inter_az',
          bytes: 2 ** 20,
          usd: 0,
          chatty: false,
        },
      ],
      trend: [{ hour: '2026-06-04T12:00:00Z', bytes: 17 * 2 ** 30, usd: 0.38 }],
      budgets: [
        { kind: 'team', name: 'payments', monthly_usd: 0.15, spent_usd: 0.38, exceeded: true },
        { kind: 'service', name: 'analytics', monthly_usd: 100, spent_usd: 1.2, exceeded: false },
      ],
      data_since: '2026-06-04T11:00:00Z',
    },
  }
}

function stubWith(resp: CostResponse, carbon?: unknown) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input)
    if (url.endsWith('/v1/cost/summary')) return jsonResponse(resp)
    if (url.endsWith('/v1/carbon')) return jsonResponse(carbon ?? { carbon_running: false })
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

const carbonFixture = {
  carbon_running: true,
  summary: {
    total_bytes: 12 * 2 ** 30,
    total_kwh: 0.22,
    total_gco2e: 88,
    by_class: { inter_az: { bytes: 10 * 2 ** 30, kwh: 0.1, gco2e: 40 } },
    by_service: { checkout: { bytes: 10 * 2 ** 30, kwh: 0.1, gco2e: 40 } },
    by_team: {
      payments: { bytes: 10 * 2 ** 30, kwh: 0.1, gco2e: 40 },
      '(unattributed)': { bytes: 2 * 2 ** 30, kwh: 0.12, gco2e: 48 },
    },
    trend: [],
    methodology: {
      measured: false,
      grid_gco2e_per_kwh: 400,
      source:
        'fixed-network transmission coefficients (Aslan et al. 2017 band, scaled by locality); operator-set grid intensity',
      note: 'coefficient-based ESTIMATE of network transmission energy — not measured device power',
    },
  },
}

describe('cost / FinOps summary (S44)', () => {
  test('sets a cloud bill beside the measured traffic', async () => {
    const sent: unknown[] = []
    const base = stubWith(summaryFixture())
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/v1/cost/bill-check')) {
        sent.push(JSON.parse(String(init?.body)))
        return jsonResponse(costBillCheck)
      }
      return base(input, init)
    })
    renderApp('/cost')
    const user = userEvent.setup()
    const compare = await screen.findByRole('button', { name: 'Compare' })
    expect(compare).toBeDisabled()
    await user.upload(
      screen.getByLabelText('Cost export'),
      new File(['lineItem/UsageType\nDataTransfer-Out-Bytes\n'], 'aws.csv', { type: 'text/csv' }),
    )
    await user.click(compare)
    const table = await screen.findByRole('table', { name: 'Billed and measured network traffic' })
    expect(sent).toEqual([{ bill: 'lineItem/UsageType\nDataTransfer-Out-Bytes\n' }])
    const zones = within(table).getByRole('row', { name: /Between zones/ })
    expect(zones).toHaveTextContent('500.0')
    expect(zones).toHaveTextContent('+252.0')
    expect(zones).toHaveTextContent('+$2.52')
    expect(within(table).getByRole('row', { name: /Between regions/ })).toHaveTextContent('-$0.05')
    expect(screen.getByText(/AWS bill for 2026-05/)).toHaveTextContent('3 lines of another month')
    expect(screen.getByText(/bills a transfer between zones at both ends/)).toBeInTheDocument()
    expect(
      screen.getByRole('table', { name: 'Network lines that are not compared' }),
    ).toHaveTextContent('$3.40')
  })

  test('traffic that has no price is not shown as free', async () => {
    const answer = summaryFixture()
    const s = answer.summary!
    Object.assign(s, {
      zones_mapped: false,
      total_usd: 0,
      unpriced_bytes: s.total_bytes,
      chatty_pairs: [],
    })
    s.by_team = { '(unattributed)': { bytes: 17 * 2 ** 30, usd: 0, unpriced_bytes: 17 * 2 ** 30 } }
    s.trend = ['11', '12'].map((hour) => ({
      hour: `2026-06-04T${hour}:00:00Z`,
      bytes: 2 ** 30,
      usd: 0,
      unpriced_bytes: 2 ** 30,
    }))
    vi.stubGlobal('fetch', stubWith(answer))
    renderApp('/cost')
    expect(await screen.findByRole('note', { name: 'zones unmapped' })).toHaveTextContent(
      'none of your traffic has a price',
    )
    const table = screen.getByRole('table', { name: 'Spend by team (showback)' })
    expect(within(table).getAllByRole('row')[1]).toHaveTextContent('no price')
    expect(screen.getByRole('heading', { name: 'Traffic by the hour' })).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent('$0.00')
    // Nobody is told whose prices these are when none was used.
    expect(screen.queryByText(/^Prices:/)).toBeNull()
  })

  test('says how much of the traffic the dollars are about', async () => {
    const answer = summaryFixture()
    const s = answer.summary!
    s.unpriced_bytes = 5 * 2 ** 30
    s.by_team['(unattributed)'].unpriced_bytes = 5 * 2 ** 30
    vi.stubGlobal('fetch', stubWith(answer))
    renderApp('/cost')
    expect(await screen.findByText(/That is for 12.0 GiB/)).toHaveTextContent(
      'The other 5.0 GiB have no price',
    )
    const table = screen.getByRole('table', { name: 'Spend by team (showback)' })
    expect(within(table).getByRole('row', { name: /payments/ })).toHaveTextContent('$0.38')
    expect(within(table).getByRole('row', { name: /unattributed/ })).toHaveTextContent('no price')
  })

  test('says why a bill was not compared, and what the measured side lacks', async () => {
    const base = stubWith(summaryFixture())
    let answer = jsonResponse(
      {
        error: { code: 'validation_failed', message: 'cost: not a bill export: line 2 is not CSV' },
      },
      422,
    )
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).endsWith('/v1/cost/bill-check') ? answer : base(input, init),
    )
    renderApp('/cost')
    const user = userEvent.setup()
    const field = await screen.findByLabelText('Cost export')
    await user.upload(field, new File(['x'], 'bill.csv'))
    await user.click(screen.getByRole('button', { name: 'Compare' }))
    expect(await screen.findByText(/line 2 is not CSV/)).toBeInTheDocument()

    answer = jsonResponse({
      ...costBillCheck,
      currency: 'EUR',
      zones_mapped: false,
      measured_from: undefined,
      measured_until: undefined,
      classes: costBillCheck.classes.map((row) => ({ ...row, difference_cost: undefined })),
      unmatched: [],
    })
    await user.click(screen.getByRole('button', { name: 'Compare' }))
    expect(await screen.findByRole('note', { name: 'bill zones unmapped' })).toBeInTheDocument()
    expect(screen.getByText(/No flows of that month are stored/)).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Billed and measured network traffic' })
    expect(table).toHaveTextContent('€27.00')
    expect(table).toHaveTextContent('—')
  })

  test('setup guidance points every tenant at its own cost maps', async () => {
    const data = summaryFixture()
    data.summary!.zones_mapped = false
    data.summary!.budgets = []
    vi.stubGlobal('fetch', stubWith(data))
    renderApp('/cost')
    const notice = await screen.findByRole('note', { name: 'zones unmapped' })
    expect(notice).toHaveTextContent('Cost maps')
    const budgets = screen.getByRole('table', { name: /budget status/i })
    expect(budgets).toHaveTextContent('Cost maps')
  })

  test('shows totals, team showback, chatty pairs and budget breach', async () => {
    vi.stubGlobal('fetch', stubWith(summaryFixture()))
    renderApp('/cost')

    // Totals + pricing provenance (freshness surfaced).
    expect((await screen.findAllByText('$0.38')).length).toBeGreaterThan(0)
    expect(screen.getByText(/as of 2026-06-01/)).toBeInTheDocument()

    // Showback table sorted by spend.
    const showback = screen.getByRole('table', { name: /spend by team/i })
    expect(within(showback).getByText('payments')).toBeInTheDocument()
    expect(within(showback).getByText('(unattributed)')).toBeInTheDocument()

    // Chatty cross-AZ pair flagged; quiet pair not.
    const pairs = screen.getByRole('table', { name: /chatty zone pairs/i })
    expect(within(pairs).getByText('chatty')).toBeInTheDocument()
    expect(within(pairs).getByText(/us-east-1a → us-east-1b/)).toBeInTheDocument()
    expect(within(pairs).getByText('ok')).toBeInTheDocument()

    // Budget breach badge.
    const budgets = screen.getByRole('table', { name: /budget status/i })
    expect(within(budgets).getByText('exceeded')).toBeInTheDocument()
    expect(within(budgets).getByText('within')).toBeInTheDocument()
  })

  test('Spanish locale uses locale-aware currency and decimal formatting', async () => {
    vi.stubGlobal('fetch', stubWith(summaryFixture()))
    renderApp('/cost', { locale: 'es' })

    expect((await screen.findAllByText(/0,38/)).length).toBeGreaterThan(0)
    expect(screen.getByText('17,0 GiB')).toBeInTheDocument()
  })

  test('makes tenant, project limitation, accumulation boundary, and range controls explicit', async () => {
    const resp = summaryFixture()
    resp.summary = {
      ...resp.summary!,
      trend: [
        { hour: new Date(Date.now() - 30 * 60 * 1000).toISOString(), bytes: 2 ** 30, usd: 0.1 },
      ],
    }
    vi.stubGlobal('fetch', stubWith(resp))
    renderApp('/cost')

    const counted = (await screen.findByText('How this is counted')).closest('details')!
    expect(counted).toHaveTextContent(/All traffic that was reported for Acme Industries/)
    expect(counted).toHaveTextContent(/Projects are not told apart here/)
    expect(counted).toHaveTextContent(/A restart rebuilds this month from the stored flows/)

    await userEvent.selectOptions(screen.getByLabelText('Over'), '1h')
    expect(screen.getAllByText('$0.10').length).toBeGreaterThan(0)
    expect(
      screen.getByRole('button', { name: 'Combine more fields in Explorer' }),
    ).toBeInTheDocument()
  })

  test('degradation honesty: volume-only mode never invents dollars', async () => {
    const resp = summaryFixture()
    resp.summary = {
      ...resp.summary!,
      priced: false,
      total_usd: 0,
      pricing_source: undefined,
      pricing_as_of: undefined,
    }
    vi.stubGlobal('fetch', stubWith(resp))
    renderApp('/cost')

    expect(await screen.findByRole('note', { name: /volume-only mode/i })).toBeInTheDocument()
    // Dollar columns say so instead of $0.00 fabrications.
    const showback = screen.getByRole('table', { name: /spend by team/i })
    expect(within(showback).getAllByText('no price')).toHaveLength(2)
    expect(within(showback).getAllByText('—')).toHaveLength(2)
  })

  test('honesty: unwired engine renders as not wired', async () => {
    vi.stubGlobal('fetch', stubWith({ cost_running: false }))
    renderApp('/cost')
    expect(await screen.findByText(/cost engine not wired/i)).toBeInTheDocument()
  })

  test('carbon card (S48): the ESG estimate renders with the methodology stated', async () => {
    vi.stubGlobal('fetch', stubWith(summaryFixture(), carbonFixture))
    renderApp('/cost')

    const table = await screen.findByRole('table', { name: /carbon by team/i })
    expect(within(table).getByText('payments')).toBeInTheDocument()
    expect(within(table).getByText('40.0')).toBeInTheDocument() // gCO2e est.
    // The methodology honesty is front and center: an ESTIMATE, never measured.
    const note = screen.getByRole('note', { name: /carbon methodology/i })
    expect(within(note).getByText(/not measured power/)).toBeInTheDocument()
    expect(within(note).getByText(/grid 400 gCO2e\/kWh/)).toBeInTheDocument()
    expect(within(note).getByText('estimate')).toBeInTheDocument() // the badge
  })

  test('carbon honesty: unwired engine renders as not wired', async () => {
    vi.stubGlobal('fetch', stubWith(summaryFixture(), { carbon_running: false }))
    renderApp('/cost')
    expect(await screen.findByText(/carbon engine not wired/i)).toBeInTheDocument()
  })

  test('a11y: the cost page passes the axe baseline', async () => {
    vi.stubGlobal('fetch', stubWith(summaryFixture(), carbonFixture))
    const { container } = renderApp('/cost')
    await screen.findAllByText('$0.38')
    await screen.findByRole('table', { name: /carbon by team/i })
    const results = await axe.run(container, {
      rules: { 'color-contrast': { enabled: false } },
    })
    expect(results.violations).toEqual([])
  })
})

// DPR-183: the engine prices each flow by its zone, so a team with MORE egress
// can cost LESS — and with only GiB and dollars on screen the honest answer
// reads like an arithmetic error. The rate is what turns it into a fact.
describe('cost attribution rates', () => {
  test('each team shows the effective rate behind its bill', async () => {
    renderApp('/cost')
    const table = await screen.findByRole('table', { name: /spend by team/i })
    expect(within(table).getByText('Cost per GiB')).toBeInTheDocument()

    const payments = within(table).getByText('payments').closest('tr')
    const analytics = within(table).getByText('analytics').closest('tr')
    if (!payments || !analytics) throw new Error('both teams must be listed')
    // 0.38 USD over 12 GiB, and 0.22 over 4 GiB: more traffic, lower rate.
    expect(within(payments).getByText('$0.0317')).toBeInTheDocument()
    expect(within(analytics).getByText('$0.0550')).toBeInTheDocument()
  })
})

describe('tenant cost maps (FX-48)', () => {
  function mapsStub(calls: { method: string; body?: unknown }[]) {
    return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (url.endsWith('/v1/cost/summary')) return jsonResponse(summaryFixture())
      if (url.endsWith('/v1/carbon')) return jsonResponse({ carbon_running: false })
      if (url.endsWith('/v1/cost/maps')) {
        calls.push({ method, body: init?.body ? JSON.parse(String(init.body)) : undefined })
        if (method === 'PUT')
          return jsonResponse({ ...JSON.parse(String(init?.body)), revision: 1 })
        return jsonResponse({ zones: '', services: '', budgets: '', revision: 0 })
      }
      return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
    }) as unknown as typeof fetch
  }

  test('a tenant sets its own maps at the revision it read', async () => {
    const calls: { method: string; body?: unknown }[] = []
    vi.stubGlobal('fetch', mapsStub(calls))
    renderApp('/cost', { me: { permissions: ['metrics.read', 'tenant.write'] } })
    const zones = await screen.findByLabelText('Zones')
    expect(screen.getByText(/No maps of its own yet/)).toBeInTheDocument()
    await userEvent.type(zones, '10.1.0.0/16=use1-az1/us-east-1')
    await userEvent.type(screen.getByLabelText('Monthly budgets (USD)'), 'team:payments=500')
    await userEvent.click(screen.getByRole('button', { name: 'Save cost maps' }))
    const put = calls.find((call) => call.method === 'PUT')
    expect(put?.body).toEqual({
      zones: '10.1.0.0/16=use1-az1/us-east-1',
      services: '',
      budgets: 'team:payments=500',
      revision: 0,
    })
    expect(await screen.findByText(/Revision 1/)).toBeInTheDocument()
  })

  test('a reader sees the maps but cannot change them', async () => {
    vi.stubGlobal('fetch', mapsStub([]))
    renderApp('/cost', { me: { permissions: ['metrics.read'] } })
    expect(await screen.findByLabelText('Zones')).toBeDisabled()
    expect(screen.queryByRole('button', { name: 'Save cost maps' })).toBeNull()
    expect(screen.getByText(/Changing them needs tenant.write/)).toBeInTheDocument()
  })
})
