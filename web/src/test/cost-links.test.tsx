// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import type { CostLink } from '../api/costLinks'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const transit: CostLink = {
  id: '10000000-0000-4000-8000-000000000001',
  name: 'Transit A',
  device: '10.0.0.1',
  device_name: 'edge-1',
  if_name: 'xe-0/0/1',
  if_index: '1',
  speed_mbps: 0,
  price_per_mbps: 0.4,
  commit_mbps: 1000,
  monthly_fee: 100,
  currency: 'EUR',
  created_at: '2026-06-01T00:00:00Z',
  updated_at: '2026-06-01T00:00:00Z',
  this_month: {
    from: '2026-06-01T00:00:00Z',
    to: '2026-06-15T00:00:00Z',
    direction: 'in',
    used_mbps: 250,
    billed_mbps: 1000,
    cost: 500,
    unused_cost: 300,
    cost_per_mbps: 2,
    measured_share: 0.5,
  },
}

// The stub keeps the terms of the first test, unless a line comes with a speed of its own.
function speed(init?: RequestInit): Partial<CostLink> {
  const sent = JSON.parse(String(init?.body)) as CostLink
  return sent.speed_mbps
    ? { ...sent, this_month: undefined, last_month: undefined, commit_mbps: 0, monthly_fee: 0 }
    : {}
}

function backend(items: CostLink[], interfaces = true) {
  const sent: { method: string; path: string; body?: unknown }[] = []
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/device/interface-outlook')
      return jsonResponse({
        items: interfaces
          ? [
              { device: '10.0.0.1', device_name: 'edge-1', if_name: 'xe-0/0/1', if_index: '1' },
              { device: '10.0.0.1', device_name: 'edge-1', if_name: 'xe-0/0/2', if_index: '2' },
            ].map((one) => ({
              ...one,
              state: 'steady',
              busy_percent: 10,
              percent_per_week: 0,
              days: 9,
            }))
          : [],
        metrics_running: true,
        threshold_percent: 80,
        history_days: 28,
        need_days: 4,
      })
    if (!path.startsWith('/v1/cost/links')) return base(input, init)
    const method = init?.method ?? 'GET'
    if (method === 'GET') return jsonResponse({ items, metrics_running: true })
    sent.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined })
    if (method === 'DELETE') {
      items = []
      return new Response(null, { status: 204 })
    }
    items = [{ ...transit, ...speed(init) }]
    return jsonResponse(items[0], method === 'POST' ? 201 : 200)
  })
  return sent
}

const everything = ['metrics.read', 'flow.agreements.read', 'flow.agreements.write']
async function card(permissions = everything) {
  renderApp('/cost', { me: { permissions } })
  const heading = await screen.findByRole('heading', { name: 'What your links cost' })
  return within(heading.closest('section') as HTMLElement)
}

test('prices a link that is chosen by name, and shows what each used Mbps really costs', async () => {
  const sent = backend([])
  const view = await card()
  expect(await view.findByText('No link has a price yet')).toBeInTheDocument()
  await userEvent.click(view.getByRole('button', { name: 'Add a link' }))
  const dialog = within(await screen.findByRole('dialog', { name: 'Add a link' }))
  await userEvent.type(await dialog.findByLabelText(/^Name/), 'Transit A')
  await userEvent.selectOptions(dialog.getByLabelText('Which interface'), 'edge-1 · xe-0/0/1')
  await userEvent.type(dialog.getByLabelText('Price for each Mbps a month'), '0.4')
  await userEvent.clear(dialog.getByLabelText('Currency'))
  await userEvent.type(dialog.getByLabelText('Currency'), 'eur')
  await userEvent.type(dialog.getByLabelText('Commit in Mbps (optional)'), '1000')
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  const row = await view.findByRole('row', { name: /Transit A/ })
  expect(row).toHaveTextContent('€300 of it for bandwidth that nobody used')
  expect(sent).toEqual([
    {
      method: 'POST',
      path: '/v1/cost/links',
      body: {
        name: 'Transit A',
        device: '10.0.0.1',
        if_name: 'xe-0/0/1',
        if_index: '1',
        speed_mbps: 0,
        price_per_mbps: 0.4,
        commit_mbps: 1000,
        monthly_fee: 0,
        currency: 'EUR',
      },
    },
  ])
  expect(row).toHaveTextContent('edge-1 · xe-0/0/1')
  expect(row).toHaveTextContent('€0.40 for each Mbps')
  expect(row).toHaveTextContent('at least 1,000 Mbps, plus €100 a month')
  expect(row).toHaveTextContent('€500250 Mbps in')
  expect(row).toHaveTextContent('worked out from the 50% of the month that was measured')
  expect(within(row).getByText('€2.00')).toBeInTheDocument() // half paid for nothing
  expect(row).toHaveTextContent('Not measured') // last month
})

test('gives a line the speed that its port does not know, without a price', async () => {
  const sent = backend([])
  const view = await card()
  await userEvent.click(await view.findByRole('button', { name: 'Add a link' }))
  const dialog = within(await screen.findByRole('dialog', { name: 'Add a link' }))
  await userEvent.type(await dialog.findByLabelText(/^Name/), 'Office B')
  await userEvent.selectOptions(dialog.getByLabelText('Which interface'), 'edge-1 · xe-0/0/2')
  expect(dialog.getByLabelText('Price for each Mbps a month')).toBeRequired()
  await userEvent.type(dialog.getByLabelText('Speed of the line in Mbps (optional)'), '20')
  expect(dialog.getByLabelText('Price for each Mbps a month')).not.toBeRequired()
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  const row = await view.findByRole('row', { name: /Office B/ })
  expect(sent[0]?.body).toMatchObject({ name: 'Office B', if_name: 'xe-0/0/2', speed_mbps: 20 })
  expect(sent[0]?.body).toMatchObject({ price_per_mbps: 0, commit_mbps: 0, monthly_fee: 0 })
  expect(row).toHaveTextContent('a line of 20 Mbps')
  expect(row).not.toHaveTextContent('for each Mbps')
})

test('changes and removes a price, and shows none to somebody who may not see prices', async () => {
  const sent = backend([transit])
  const view = await card()
  await userEvent.click(await view.findByRole('button', { name: 'Actions for Transit A' }))
  await userEvent.click(screen.getByRole('menuitem', { name: 'Change' }))
  const dialog = within(await screen.findByRole('dialog', { name: 'Change Transit A' }))
  expect(await dialog.findByLabelText('Price for each Mbps a month')).toHaveValue(0.4)
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(sent[0]).toMatchObject({ method: 'PUT' }))
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  await userEvent.click(view.getByRole('button', { name: 'Actions for Transit A' }))
  await userEvent.click(screen.getByRole('menuitem', { name: 'Remove' }))
  await userEvent.click(
    within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove' }),
  )
  expect(await view.findByText('No link has a price yet')).toBeInTheDocument()
})

test('says where interfaces come from when there are none', async () => {
  backend([], false)
  const view = await card()
  await userEvent.click(await view.findByRole('button', { name: 'Add a link' }))
  expect(await screen.findByText('No interface has reported its rate')).toBeInTheDocument()
})

test('hides prices from somebody without the permission for them', async () => {
  backend([transit])
  renderApp('/cost', { me: { permissions: ['metrics.read'] } })
  await screen.findByRole('heading', { name: 'Cost' })
  expect(screen.queryByText('What your links cost')).toBeNull()
})
