// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'

function controls() {
  return within(screen.getByRole('group', { name: 'Path view controls' }))
}

describe('collapsing the ends of the route on the path graph', () => {
  test('folds the first hops into one node, keeps it in the link and opens it again', async () => {
    const user = userEvent.setup()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(window.navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    renderApp('/path')
    const graph = await screen.findByRole('group', {
      name: /network path to 1\.1\.1\.1 from 2 vantages/i,
    })
    // The control plane's first two hops: 10.0.0.1, then two ECMP branches.
    const first = controls().getByLabelText('Collapse first (hops)')
    await user.clear(first)
    await user.type(first, '2')
    const start = await within(graph).findByRole('button', {
      name: /^3 hops collapsed at the start of the route/i,
    })
    expect(within(graph).queryByRole('button', { name: /^hop 10\.0\.0\.1\b/i })).toBeNull()

    await user.click(controls().getByRole('button', { name: 'Copy link' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledOnce())
    expect(new URL(String(writeText.mock.calls[0][0])).searchParams.get('path_near')).toBe('2')

    await user.click(start)
    const details = screen.getByRole('region', { name: /selected hop/i })
    expect(within(details).getByText('First 3 hops, collapsed')).toBeInTheDocument()
    await user.click(within(details).getByRole('button', { name: 'Show each hop' }))
    expect(controls().getByLabelText('Collapse first (hops)')).toHaveValue(0)
    expect(
      await within(graph).findByRole('button', { name: /^hop 10\.0\.0\.1\b/i }),
    ).toBeInTheDocument()
  })
})
