// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

/** Each browser test is listed in the words of the form that made it. */
test('the list tells a page load from a recorded visit and an API transaction', async () => {
  const fallback = defaultFetch()
  const browser = (id: string, driver: string, actions: string[] | string) => ({
    id,
    name: id,
    type: 'browser',
    target: 'https://shop.example/',
    interval_seconds: 60,
    enabled: true,
    params: {
      browser_driver: driver,
      script:
        typeof actions === 'string'
          ? actions
          : JSON.stringify({ steps: actions.map((action) => ({ action })) }),
    },
  })
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) =>
    pathOf(input) === '/v1/tests'
      ? Promise.resolve(
          jsonResponse({
            items: [
              browser('front', 'browser', ['goto']),
              browser('sign-in', 'browser', ['goto', 'fill', 'click']),
              browser('orders', 'http', ['request']),
              browser('pages', 'http', ['goto', 'assert_status']),
              browser('broken', 'http', 'not a script'),
            ],
          }),
        )
      : fallback(input, init),
  )
  renderApp('/targets')
  const table = await screen.findByRole('table', { name: 'Synthetic tests' })
  for (const [name, kind] of [
    ['front', 'Page load'],
    ['sign-in', 'Login or checkout'],
    ['orders', 'API transaction'],
    ['pages', 'HTTP transaction'],
    ['broken', 'HTTP transaction'],
  ])
    expect(within(table).getByText(name).closest('tr')).toHaveTextContent(kind)
})
