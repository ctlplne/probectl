// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { Incident } from '../api/incidents'

const me = {
  user_id: 'u-sam',
  email: 'sam@example.com',
  display_name: 'Sam Ito',
  permissions: ['incident.read', 'incident.write', 'alert.read', 'alert.write'],
}
const sam = { user_id: 'u-sam', by: 'Sam Ito', at: '2026-01-01T00:02:00Z' }
const dana = { user_id: 'u-dana', by: 'Dana Reyes', at: '2026-01-01T00:02:00Z' }

/** One incident, on a server that answers a change the way the real one does: without the signals. */
function serve(taken?: Incident['taken'], refuse?: string) {
  const incident = {
    id: 'inc-1',
    tenant_id: 't',
    status: 'open',
    severity: 'critical',
    title: 'The shop fails',
    target: 'shop.example',
    started_at: '2026-01-01T00:00:00Z',
    last_seen_at: '2026-01-01T00:01:00Z',
    signal_count: 1,
    taken,
  } as Incident
  const signals = [
    {
      plane: 'network',
      kind: 'alert.firing',
      severity: 'critical',
      title: 'The shop fails from Office A',
      target: 'shop.example',
      occurred_at: '2026-01-01T00:00:00Z',
    },
  ]
  const sent: unknown[] = []
  const base = defaultFetch()
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
      if (path !== '/v1/incidents/inc-1') return base(input, init)
      if (init?.method !== 'PATCH') return jsonResponse({ ...incident, signals })
      const change = JSON.parse(String(init.body))
      sent.push(change)
      if (refuse) return jsonResponse({ error: { code: 'conflict', message: refuse } }, 409)
      if (change.status) incident.status = change.status
      else incident.taken = change.taken ? sam : undefined
      return jsonResponse(incident)
    }),
  )
  return sent
}

test('somebody says that they are on an incident, and gives it back', async () => {
  const user = userEvent.setup()
  const sent = serve()
  renderApp('/incidents', { me })
  expect(await screen.findByRole('columnheader', { name: 'On it' })).toBeInTheDocument()
  expect(screen.getByRole('cell', { name: 'Nobody yet' })).toBeInTheDocument()

  await user.click(screen.getByRole('button', { name: 'The shop fails' }))
  await user.click(await screen.findByRole('button', { name: "I'm on it" }))
  expect(await screen.findByText('You are on it')).toBeInTheDocument()
  expect(await screen.findByText('Sam Ito (you)')).toBeInTheDocument()
  // The answer has no signals. The room keeps those that it shows.
  expect(screen.getAllByText(/The shop fails from Office A/).length).toBeGreaterThan(0)

  await user.click(screen.getByRole('button', { name: 'Give it back' }))
  expect(await screen.findByText('Nobody yet')).toBeInTheDocument()
  expect(sent).toEqual([{ taken: true }, { taken: false, taken_from: 'u-sam' }])
})

test('a colleague is seen by name, and is asked first only by the server', async () => {
  const user = userEvent.setup()
  const sent = serve(dana, 'Lee Wong has this incident since 00:03 UTC on 1 January')
  renderApp('/incidents', { me })
  expect(await screen.findByRole('cell', { name: 'Dana Reyes' })).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'The shop fails' }))
  await user.click(await screen.findByRole('button', { name: 'Take it over' }))
  // Meanwhile Lee took it over from Dana.
  expect(await screen.findByText(/Lee Wong has this incident/)).toBeInTheDocument()
  expect(sent).toEqual([{ taken: true, taken_from: 'u-dana' }])
})

test('who may only look sees who is on it, and no button', async () => {
  serve(dana)
  renderApp('/incidents?incident=inc-1', { me: { ...me, permissions: ['incident.read'] } })
  expect(await screen.findByText('Dana Reyes')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /on it|over|back$/i })).toBeNull()
})

test('a resolved incident still shows what happened in it', async () => {
  const user = userEvent.setup()
  serve(sam)
  renderApp('/incidents?incident=inc-1', { me })
  await user.click(await screen.findByRole('button', { name: 'Resolve' }))
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Reopen incident' })).toBeInTheDocument(),
  )
  expect(screen.getAllByText(/The shop fails from Office A/).length).toBeGreaterThan(0)
  expect(screen.getByText('Sam Ito (you)')).toBeInTheDocument()
})
