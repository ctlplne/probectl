// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { afterEach, describe, expect, test, vi } from 'vitest'
import { act, screen, within } from '@testing-library/react'
import { renderApp } from './renderApp'

afterEach(() => vi.restoreAllMocks())

async function focusHop(name: RegExp) {
  const graph = await screen.findByRole('group', { name: /network path to 1\.1\.1\.1/i })
  const hop = within(graph).getByRole('button', { name })
  act(() => hop.focus())
  return screen.getByRole('presentation')
}

describe('a hop card', () => {
  // The graph scrolls inside a clipping canvas; a card drawn there was cut
  // off at the bottom of a short graph.
  test('renders beside the canvas, where the graph cannot clip it', async () => {
    const { container } = renderApp('/path')
    const card = await focusHop(/hop 10\.20\.0\.1/i)
    expect(within(card).getByText('10.20.0.1')).toBeInTheDocument()
    expect(
      within(screen.getByRole('region', { name: 'Path graph' })).queryByRole('presentation'),
    ).toBeNull()
    expect(container.querySelector('[data-path-graph-cards]')).toContainElement(card)
  })

  test('opens toward the side with room: leftward on the right half of the graph', async () => {
    // A 1000-pixel layer with the graph at its top-left corner.
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: Element,
    ) {
      const width = this.hasAttribute('data-path-graph-cards') ? 1000 : 0
      return { left: 0, top: 0, right: width, bottom: 0, width, height: 0, x: 0, y: 0, toJSON() {} }
    })
    renderApp('/path')
    const target = await focusHop(/target 1\.1\.1\.1/i)
    expect(target.style.right).not.toBe('')
    expect(target.style.left).toBe('')
    act(() => (document.activeElement as HTMLElement).blur())
    const first = await focusHop(/hop 10\.0\.0\.1\b/i)
    expect(first.style.left).not.toBe('')
    expect(first.style.right).toBe('')
  })
})
