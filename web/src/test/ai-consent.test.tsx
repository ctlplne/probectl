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
import { AIConsentCard } from '../routes/admin/AIConsentCard'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

afterEach(() => vi.unstubAllGlobals())

function show(permissions: string[], reply?: (allowed: boolean) => Response) {
  const fallback = defaultFetch()
  const server = { allowed: false, sent: [] as unknown[] }
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) !== '/v1/ai/consent') return fallback(input, init)
    if (init?.method === 'PUT') {
      const body = JSON.parse(String(init.body)) as { ai_remote_egress: boolean }
      server.sent.push(body)
      if (reply) return Promise.resolve(reply(body.ai_remote_egress))
      server.allowed = body.ai_remote_egress
    }
    return Promise.resolve(jsonResponse({ ai_remote_egress: server.allowed }))
  })
  render(
    <Providers>
      <AuthContext.Provider
        value={{
          tenant: { id: 'red', name: 'red', slug: 'red' },
          tenants: [],
          user: { id: 'admin', email: 'admin@example.test', name: 'Admin' },
          permissions,
          switchTenant: () => {},
          signOut: () => {},
        }}
      >
        <AIConsentCard />
      </AuthContext.Provider>
    </Providers>,
  )
  return server
}

test('an admin allows outside AI, then stops it, and confirms each change', async () => {
  const server = show(['governance.read', 'governance.write'])
  expect(await screen.findByText('Not allowed')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Allow outside AI' }))
  expect(server.sent).toEqual([])
  const allow = await screen.findByRole('dialog', { name: 'Allow AI outside probectl' })
  await userEvent.click(within(allow).getByRole('button', { name: 'Allow' }))
  expect(await screen.findByText('Allowed')).toBeInTheDocument()

  await userEvent.click(screen.getByRole('button', { name: 'Stop outside AI' }))
  const stop = await screen.findByRole('dialog', { name: 'Stop AI outside probectl' })
  await userEvent.click(within(stop).getByRole('button', { name: 'Stop' }))
  expect(await screen.findByText('Not allowed')).toBeInTheDocument()
  expect(server.sent).toEqual([{ ai_remote_egress: true }, { ai_remote_egress: false }])
})

test('a failed save says why and leaves the answer as it was', async () => {
  show(['governance.read', 'governance.write'], () =>
    jsonResponse({ error: { code: 'internal', message: 'AI consent update failed' } }, 500),
  )
  await userEvent.click(await screen.findByRole('button', { name: 'Allow outside AI' }))
  const dialog = await screen.findByRole('dialog', { name: 'Allow AI outside probectl' })
  await userEvent.click(within(dialog).getByRole('button', { name: 'Allow' }))
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('AI consent update failed')
  expect(screen.getByText('Not allowed')).toBeInTheDocument()
})

test('someone who cannot change it sees the answer but no button', async () => {
  show(['governance.read'])
  expect(await screen.findByText('Not allowed')).toBeInTheDocument()
  expect(screen.queryByRole('button')).toBeNull()
})

test('someone who cannot read it sees nothing', async () => {
  const server = show(['test.read'])
  await waitFor(() => expect(screen.queryByText('AI outside probectl')).toBeNull())
  expect(server.sent).toEqual([])
})
