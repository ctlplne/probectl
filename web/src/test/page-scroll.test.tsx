// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { act, fireEvent, render, screen } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { expect, test, vi } from 'vitest'
import { Providers } from '../App'
import { AuthProvider } from '../auth/AuthProvider'
import { TimeProvider } from '../time/TimeProvider'
import { AppShell } from '../shell/AppShell'
import { defaultFetch } from './fetchStub'

test('a page opens at its top, and the way back finds the place again', async () => {
  vi.stubGlobal('fetch', defaultFetch())
  const router = createMemoryRouter(
    [{ path: '/', element: <AppShell />, children: [{ path: '*', element: <p>a page</p> }] }],
    { initialEntries: ['/targets'] },
  )
  render(
    <Providers>
      <AuthProvider>
        <TimeProvider>
          <RouterProvider router={router} />
        </TimeProvider>
      </AuthProvider>
    </Providers>,
  )
  const main = await screen.findByRole('main')
  fireEvent.scroll(main, { target: { scrollTop: 900 } })

  await act(() => router.navigate('/admin'))
  expect(main.scrollTop).toBe(0)
  await act(() => router.navigate(-1))
  expect(main.scrollTop).toBe(900)

  // A filter leaves the page where it is. Another section of it is another page.
  await act(() => router.navigate('/targets?type=http'))
  expect(main.scrollTop).toBe(900)
  await act(() => router.navigate('/targets?type=http&section=paths'))
  expect(main.scrollTop).toBe(0)
})
