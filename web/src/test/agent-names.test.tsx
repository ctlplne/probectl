// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { makeQueryClient } from '../api/queryClient'
import { AuthContext, type AuthContextValue } from '../auth/AuthProvider'
import { AgentName } from '../components/AgentName'
import { jsonResponse } from './fetchStub'

test('an agent is shown by its name, and by its ID where it has none', async () => {
  const asked: string[] = []
  vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
    const url = new URL(
      String(input instanceof Request ? input.url : input),
      'https://local.invalid',
    )
    asked.push(url.search)
    // Two pages: the wanted agent is on the second.
    return url.searchParams.get('after')
      ? jsonResponse({ items: [{ id: 'id-2', name: 'Branch office', hostname: 'pi-7' }] })
      : jsonResponse({
          items: [{ id: 'id-1', name: '', hostname: 'laptop-1' }],
          next_cursor: 'id-1',
        })
  })
  const auth = { tenant: { id: 'tenant-a', name: 'A' } } as unknown as AuthContextValue
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <AuthContext.Provider value={auth}>
        <AgentName id="id-1" />
        <AgentName id="id-2" />
        <AgentName id="id-3" />
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
  expect(await screen.findByText('Branch office')).toHaveAttribute('title', 'id-2')
  expect(screen.getByText('laptop-1')).toBeVisible()
  expect(screen.getByText('id-3')).toBeVisible()
  expect(asked).toHaveLength(2)
})

test('without the right to read the fleet the ID stays', async () => {
  const fetcher = vi.fn(async () => jsonResponse({ error: { code: 'forbidden' } }, 403))
  vi.stubGlobal('fetch', fetcher)
  const auth = { tenant: { id: 'tenant-a', name: 'A' } } as unknown as AuthContextValue
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <AuthContext.Provider value={auth}>
        <AgentName id="id-1" />
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
  // Until the answer is in, no ID stands where a name may follow.
  expect(screen.getByText('…')).toBeVisible()
  expect(await screen.findByText('id-1')).toBeVisible()
  expect(fetcher).toHaveBeenCalledTimes(1)
})
