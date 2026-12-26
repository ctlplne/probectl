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
import type { SLOsResponse } from '../api/slos'

/** FX-48 (F42): a tenant creates, edits and deletes its own SLOs. */

const statuses: SLOsResponse = {
  slo_running: true,
  items: [
    {
      name: 'checkout-availability',
      source: 'tenant',
      service: 'checkout',
      objective: 0.99,
      window: '30d',
      attainment: 1,
      error_budget_remaining: 1,
      total_events: 60,
      cold_start: false,
      burn_rates: [],
    },
    {
      name: 'edge-availability',
      source: 'deployment',
      service: 'edge',
      objective: 0.999,
      window: '7d',
      attainment: 1,
      error_budget_remaining: 1,
      total_events: 60,
      cold_start: false,
      burn_rates: [],
    },
  ],
}

const stored = {
  name: 'checkout-availability',
  document: 'apiVersion: openslo/v1\nkind: SLO\nmetadata:\n  name: checkout-availability\n',
  revision: 3,
  created_at: '2026-12-20T10:00:00Z',
  updated_at: '2026-12-20T11:00:00Z',
}

type Call = { method: string; url: string; body: unknown }

function stub(calls: Call[]) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined })
    if (url.endsWith('/v1/slos')) return jsonResponse(statuses)
    if (url.includes('/v1/tests'))
      return jsonResponse({
        items: [
          { id: 'test-1', name: 'Checkout edge', type: 'http', target: 'https://checkout.example' },
        ],
        next_cursor: '',
      })
    if (url.endsWith('/v1/slos/definitions/checkout-availability') && method === 'GET')
      return jsonResponse(stored)
    if (url.endsWith('/v1/slos/definitions/checkout-availability') && method === 'PUT')
      return jsonResponse({ ...stored, revision: 4 })
    if (url.endsWith('/v1/slos/definitions/checkout-availability') && method === 'DELETE')
      return new Response(null, { status: 204 })
    if (url.endsWith('/v1/slos/definitions') && method === 'POST')
      return jsonResponse({ ...stored, name: 'pay-availability', revision: 1 }, 201)
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

const writer = { me: { permissions: ['metrics.read', 'alert.write', 'test.read'] } }

describe('tenant SLO authoring (FX-48)', () => {
  test('creates an SLO from one of the tenant’s tests as an OpenSLO document', async () => {
    const calls: Call[] = []
    vi.stubGlobal('fetch', stub(calls))
    renderApp('/slos', writer)
    await userEvent.click(await screen.findByRole('button', { name: 'New SLO' }))
    const dialog = await screen.findByRole('dialog', { name: 'New SLO' })
    await userEvent.type(within(dialog).getByLabelText('Name'), 'pay-availability')
    await userEvent.type(within(dialog).getByLabelText('Service'), 'payments')
    await userEvent.selectOptions(within(dialog).getByLabelText('Test'), 'test-1')
    await userEvent.clear(within(dialog).getByLabelText('Objective (%)'))
    await userEvent.type(within(dialog).getByLabelText('Objective (%)'), '99.95')
    await userEvent.selectOptions(within(dialog).getByLabelText('Window'), '7d')
    await userEvent.type(
      within(dialog).getByLabelText('What a miss costs (optional)'),
      'We owe the shop 5% of the month.',
    )
    const createButton = screen.getByRole('button', { name: 'Create SLO' })
    expect(within(dialog).getByLabelText('Objective (%)')).toHaveValue('99.95')
    expect(createButton).toBeEnabled()
    await userEvent.click(createButton)
    const post = calls.find((call) => call.method === 'POST')
    expect(post).toBeDefined()
    const document = JSON.parse((post?.body as { document: string }).document)
    expect(document.metadata.name).toBe('pay-availability')
    expect(document.spec.service).toBe('payments')
    expect(document.spec.description).toBe('We owe the shop 5% of the month.')
    expect(document.spec.objectives[0].target).toBe(0.9995)
    expect(document.spec.timeWindow[0]).toEqual({ duration: '7d', isRolling: true })
    expect(document.spec.indicator.spec.ratioMetric.good.metricSource.spec).toEqual({
      canary_type: 'http',
      test_id: 'test-1',
      outcome: 'success',
    })
    expect(document.spec.indicator.spec.ratioMetric.total.metricSource.spec).toEqual({
      canary_type: 'http',
      test_id: 'test-1',
    })
  })

  test('creates an SLO over the tenant’s own counters (F42)', async () => {
    const calls: Call[] = []
    vi.stubGlobal('fetch', stub(calls))
    renderApp('/slos', writer)
    await userEvent.click(await screen.findByRole('button', { name: 'New SLO' }))
    const dialog = await screen.findByRole('dialog', { name: 'New SLO' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Source'), 'metric')
    expect(within(dialog).queryByLabelText('Test')).toBeNull()
    await userEvent.type(within(dialog).getByLabelText('Name'), 'checkout-requests')
    await userEvent.type(within(dialog).getByLabelText('Service'), 'checkout')
    const createButton = screen.getByRole('button', { name: 'Create SLO' })
    expect(createButton).toBeDisabled()
    await userEvent.type(
      within(dialog).getByLabelText('Failed events counter'),
      'checkout_requests_total{{outcome="error"}',
    )
    await userEvent.type(
      within(dialog).getByLabelText('All events counter'),
      'checkout_requests_total',
    )
    expect(createButton).toBeEnabled()
    await userEvent.click(createButton)
    const post = calls.find((call) => call.method === 'POST')
    const document = JSON.parse((post?.body as { document: string }).document)
    expect(document.metadata.name).toBe('checkout-requests')
    expect(document.spec.indicator.spec.ratioMetric).toEqual({
      counter: true,
      bad: {
        metricSource: {
          type: 'prometheus',
          spec: { query: 'checkout_requests_total{outcome="error"}' },
        },
      },
      total: {
        metricSource: { type: 'prometheus', spec: { query: 'checkout_requests_total' } },
      },
    })
    expect(document.spec.objectives[0].target).toBe(0.999)
  })

  test('counts successful events when asked, and a pasted document is sent as written', async () => {
    const calls: Call[] = []
    vi.stubGlobal('fetch', stub(calls))
    renderApp('/slos', writer)
    await userEvent.click(await screen.findByRole('button', { name: 'New SLO' }))
    const dialog = await screen.findByRole('dialog', { name: 'New SLO' })
    await userEvent.selectOptions(within(dialog).getByLabelText('Source'), 'metric')
    await userEvent.selectOptions(within(dialog).getByLabelText('Count'), 'good')
    await userEvent.type(within(dialog).getByLabelText('Name'), 'checkout-ok')
    await userEvent.type(within(dialog).getByLabelText('Service'), 'checkout')
    await userEvent.type(within(dialog).getByLabelText('Successful events counter'), 'ok_total')
    await userEvent.type(within(dialog).getByLabelText('All events counter'), 'all_total')
    await userEvent.click(screen.getByRole('button', { name: 'Create SLO' }))
    const ratio = JSON.parse(
      (calls.find((call) => call.method === 'POST')?.body as { document: string }).document,
    ).spec.indicator.spec.ratioMetric
    expect(Object.keys(ratio).sort()).toEqual(['counter', 'good', 'total'])
    expect(ratio.good.metricSource.spec.query).toBe('ok_total')
  })

  test('edits a tenant SLO at the revision it read and deletes one; deployment SLOs stay read-only', async () => {
    const calls: Call[] = []
    vi.stubGlobal('fetch', stub(calls))
    renderApp('/slos', writer)
    const table = await screen.findByRole('table', { name: /slo statuses/i })
    const deployment = within(table).getByText('edge-availability').closest('tr') as HTMLElement
    expect(within(deployment).queryByRole('button', { name: 'Edit' })).toBeNull()
    const tenant = within(table).getByText('checkout-availability').closest('tr') as HTMLElement
    await userEvent.click(within(tenant).getByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog', { name: 'Edit SLO: checkout-availability' })
    const editor = await within(dialog).findByLabelText('OpenSLO v1 document')
    await userEvent.type(editor, '# tightened')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    const put = calls.find((call) => call.method === 'PUT')
    expect(put?.body).toMatchObject({ revision: 3 })
    expect((put?.body as { document: string }).document).toContain('# tightened')

    await userEvent.click(within(tenant).getByRole('button', { name: 'Delete' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Delete SLO' }))
    expect(calls.some((call) => call.method === 'DELETE')).toBe(true)
  })

  test('says so when the tests cannot load or a delete is refused', async () => {
    const base = stub([])
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.includes('/v1/tests'))
          return jsonResponse(
            { error: { code: 'forbidden', message: 'missing permission: test.read' } },
            403,
          )
        if (url.endsWith('/v1/slos/definitions/checkout-availability') && init?.method === 'DELETE')
          return jsonResponse(
            { error: { code: 'conflict', message: 'the SLO changed; reload it' } },
            409,
          )
        return base(input, init)
      }),
    )
    renderApp('/slos', writer)
    await userEvent.click(await screen.findByRole('button', { name: 'New SLO' }))
    const dialog = await screen.findByRole('dialog', { name: 'New SLO' })
    expect(await within(dialog).findByText('Tests could not be loaded')).toBeInTheDocument()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close dialog' }))

    const table = await screen.findByRole('table', { name: /slo statuses/i })
    const tenant = within(table).getByText('checkout-availability').closest('tr') as HTMLElement
    await userEvent.click(within(tenant).getByRole('button', { name: 'Delete' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Delete SLO' }))
    const confirm = await screen.findByRole('dialog', { name: 'Delete SLO checkout-availability' })
    expect(await within(confirm).findByText('The SLO was not deleted')).toBeInTheDocument()
    await userEvent.click(within(confirm).getByRole('button', { name: 'Close dialog' }))
    await userEvent.click(within(tenant).getByRole('button', { name: 'Delete' }))
    const reopened = await screen.findByRole('dialog', { name: 'Delete SLO checkout-availability' })
    expect(within(reopened).queryByText('The SLO was not deleted')).toBeNull()
  })

  test('a reader sees no authoring controls', async () => {
    vi.stubGlobal('fetch', stub([]))
    renderApp('/slos', { me: { permissions: ['metrics.read'] } })
    const table = await screen.findByRole('table', { name: /slo statuses/i })
    expect(screen.queryByRole('button', { name: 'New SLO' })).toBeNull()
    expect(within(table).queryByRole('button', { name: 'Edit' })).toBeNull()
  })

  test('a11y: the New SLO dialog passes the axe baseline', async () => {
    vi.stubGlobal('fetch', stub([]))
    renderApp('/slos', writer)
    await userEvent.click(await screen.findByRole('button', { name: 'New SLO' }))
    const dialog = await screen.findByRole('dialog', { name: 'New SLO' })
    const result = await axe.run(dialog)
    expect(result.violations).toEqual([])
  })
})
