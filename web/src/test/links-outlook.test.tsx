// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import type { InterfaceOutlook, InterfaceOutlookList } from '../api/interfaceOutlook'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const inDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString()

const link = (name: string, rest: Partial<InterfaceOutlook>): InterfaceOutlook => ({
  agent_id: 'c1',
  device: '10.0.0.1',
  device_name: 'edge-1',
  if_name: name,
  state: 'steady',
  busy_percent: 10,
  percent_per_week: 0,
  days: 28,
  ...rest,
})

function openCapacity(answer: Partial<InterfaceOutlookList>) {
  const asked: string[] = []
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) !== '/v1/device/interface-outlook') return base(input, init)
    asked.push(new URL(String(input), 'https://x.invalid').search)
    return jsonResponse({
      items: [],
      metrics_running: true,
      threshold_percent: 80,
      history_days: 28,
      need_days: 4,
      ...answer,
    })
  })
  renderApp('/capacity', { me: { permissions: ['metrics.read'] } })
  return asked
}

test('says which links are full, which fill up and when, and hides the calm ones', async () => {
  const asked = openCapacity({
    items: [
      link('full', { state: 'reached', busy_percent: 93 }),
      link('soon', {
        state: 'filling',
        busy_percent: 71,
        percent_per_week: 3.2,
        reaches_at: inDays(19),
      }),
      link('calm', { percent_per_week: -1.5 }),
    ],
  })
  const table = await screen.findByRole('table', { name: 'Links that fill up' })
  const rows = () =>
    within(table)
      .getAllByRole('row')
      .slice(1)
      .map((row) => row.textContent)
  expect(rows()).toHaveLength(2)
  expect(rows()[0]).toMatch(/^fulledge-193%steadyNow$/)
  expect(rows()[1]).toMatch(/^soonedge-171%\+3\.2 pointsin 19 days/)

  fireEvent.click(screen.getByRole('button', { name: 'Show all 3 links' }))
  expect(rows()[2]).toMatch(/^calmedge-110%-1\.5 pointsNot within a year$/)

  fireEvent.change(screen.getByLabelText('Full means'), { target: { value: '90' } })
  await waitFor(() => expect(asked.at(-1)).toBe('?threshold=90'))
})

test('says why no link has a date yet', async () => {
  openCapacity({ items: [link('new', { state: 'young', days: 1, busy_percent: 3 })] })
  expect(await screen.findByText(/a date takes 4 days of readings/)).toBeVisible()
  const table = screen.getByRole('table', { name: 'Links that fill up' })
  expect(table).toHaveTextContent('In 3 days, when there are enough readings')
  expect(table).toHaveTextContent('not known yet')
  expect(table).not.toHaveTextContent('steady')
})

test('says that metrics kept in memory never give a date', async () => {
  openCapacity({ items: [link('new', { state: 'young', days: 1 })], kept_hours: 1 })
  expect(await screen.findByText(/in memory for 1 hours, and a date takes 4 days/)).toBeVisible()
})

test('leads to adding a device when no link has reported', async () => {
  openCapacity({})
  expect(await screen.findByRole('link', { name: 'Add a device' })).toHaveAttribute(
    'href',
    '/planes/device',
  )
})

test('an install without metrics says so', async () => {
  openCapacity({ metrics_running: false })
  expect(await screen.findByText('This install keeps no metrics')).toBeVisible()
})
