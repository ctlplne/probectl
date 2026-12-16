// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { Providers } from '../App'
import { AuthContext } from '../auth/AuthProvider'
import { TimeProvider } from '../time/TimeProvider'
import { EgressAllowlistCard } from '../routes/admin/EgressAllowlistCard'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

afterEach(() => vi.unstubAllGlobals())

const entry = {
  id: '11111111-1111-4111-8111-111111111111',
  tenant_id: '00000000-0000-0000-0000-000000000001',
  entry: '10.20.30.0/24',
  note: 'on-call bridge',
  created_by: 'u1',
  created_at: '2026-12-16T10:00:00Z',
}

test('an admin approves and removes an internal destination', async () => {
  const fallback = defaultFetch()
  let items = [entry]
  const posted: unknown[] = []
  const deleted: string[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/egress-allowlist' && (init?.method ?? 'GET') === 'GET')
      return Promise.resolve(jsonResponse({ items }))
    if (path === '/v1/egress-allowlist' && init?.method === 'POST') {
      const body = JSON.parse(String(init.body)) as { entry: string }
      posted.push(body)
      const created = {
        ...entry,
        id: '22222222-2222-4222-8222-222222222222',
        entry: body.entry,
        note: '',
      }
      items = [...items, created]
      return Promise.resolve(jsonResponse(created, 201))
    }
    if (path.startsWith('/v1/egress-allowlist/') && init?.method === 'DELETE') {
      deleted.push(path)
      items = items.filter((e) => !path.endsWith(e.id))
      return Promise.resolve(new Response(null, { status: 204 }))
    }
    return fallback(input, init)
  })
  render(
    <Providers>
      <AuthContext.Provider
        value={{
          tenant: { id: 'red', name: 'red', slug: 'red' },
          tenants: [],
          user: { id: 'admin', email: 'admin@example.test', name: 'Admin' },
          permissions: ['alert.read', 'test.allow_private'],
          switchTenant: () => {},
          signOut: () => {},
        }}
      >
        <TimeProvider>
          <EgressAllowlistCard />
        </TimeProvider>
      </AuthContext.Provider>
    </Providers>,
  )
  expect(await screen.findByText('10.20.30.0/24')).toBeInTheDocument()
  await userEvent.type(screen.getByLabelText('Hostname, address or range'), 'alerts.corp.example')
  await userEvent.click(screen.getByRole('button', { name: 'Approve destination' }))
  await waitFor(() => expect(posted).toEqual([{ entry: 'alerts.corp.example' }]))
  expect(await screen.findByText('alerts.corp.example')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Remove 10.20.30.0/24' }))
  const dialog = await screen.findByRole('dialog', { name: 'Remove internal destination' })
  await userEvent.click(within(dialog).getByRole('button', { name: 'Remove' }))
  await waitFor(() => expect(deleted).toEqual([`/v1/egress-allowlist/${entry.id}`]))
  await waitFor(() => expect(screen.queryByText('10.20.30.0/24')).toBeNull())
})
