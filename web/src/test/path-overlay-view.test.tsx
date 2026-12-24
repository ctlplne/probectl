// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { act, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'

// The fixture catalog serves edge-dns's overlay: the control plane and
// agent-1, entering through different providers and sharing the transit hop
// and the target.
async function overlayGraph() {
  return screen.findByRole('group', { name: /network path to 1\.1\.1\.1 from 2 vantages/i })
}

describe('path overlay view', () => {
  test('draws every vantage on one graph and shares the hops they have in common', async () => {
    renderApp('/path')
    const graph = await overlayGraph()
    expect(within(graph).getByRole('button', { name: 'Vantage Control plane' })).toBeInTheDocument()
    expect(within(graph).getByRole('button', { name: 'Vantage agent-1' })).toBeInTheDocument()
    expect(
      within(graph).getByRole('button', {
        name: /hop 192\.0\.2\.9, ae-3\.transit\.example, AS64500 TRANSIT-EXAMPLE.*traced from 2 vantages/i,
      }),
    ).toBeInTheDocument()
    const legend = screen.getByRole('list', { name: 'Legend' })
    expect(within(legend).getByText('AS64500 TRANSIT-EXAMPLE')).toBeInTheDocument()
    expect(within(legend).getByText('AS64501 EDGE-ISP-EXAMPLE')).toBeInTheDocument()
    expect(within(legend).getByText('AS13335 CLOUDFLARENET')).toBeInTheDocument()
  })

  test('reports where it breaks, and marks a delay step once it meets the threshold', async () => {
    const user = userEvent.setup()
    renderApp('/path')
    await overlayGraph()
    const summary = screen.getByRole('region', { name: 'Where it breaks' })
    // The control plane's lossy ECMP branch answered 11 of 12 probes.
    expect(within(summary).getByText(/loss starts at/i)).toHaveTextContent(/172\.16\.3\.2/)
    expect(within(summary).getByText('No link adds 30 ms or more.')).toBeInTheDocument()

    const threshold = screen.getByLabelText('Delay ≥ (ms)')
    await user.clear(threshold)
    await user.type(threshold, '5')
    expect(within(summary).getByText(/biggest delay step/i)).toHaveTextContent(
      /\+7\.4 ms between 198\.51\.100\.18 and ae-3\.transit\.example/,
    )
    expect(within(await overlayGraph()).getAllByText(/^\+\d/).length).toBeGreaterThan(0)
  })

  test('collapses a run of hops in one network and opens it again', async () => {
    const user = userEvent.setup()
    renderApp('/path')
    await overlayGraph()
    await user.click(screen.getByRole('button', { name: 'Group by network' }))
    const graph = await overlayGraph()
    const capsule = within(graph).getByRole('button', {
      name: /2 hops in AS64501 EDGE-ISP-EXAMPLE/i,
    })
    await user.click(capsule)
    const details = screen.getByRole('region', { name: /selected hop/i })
    expect(within(details).getByText('AS64501 EDGE-ISP-EXAMPLE · 2 hops')).toBeInTheDocument()
    await user.click(within(details).getByRole('button', { name: 'Show each hop' }))
    expect(within(graph).queryByRole('button', { name: /2 hops in AS64501/i })).toBeNull()
    expect(within(graph).getByRole('button', { name: /hop 198\.51\.100\.17/i })).toBeInTheDocument()
  })

  test('selects a hop from the keyboard and clears it with Escape', async () => {
    const user = userEvent.setup()
    renderApp('/path')
    const graph = await overlayGraph()
    const shared = within(graph).getByRole('button', {
      name: /hop 192\.0\.2\.9, ae-3\.transit\.example/i,
    })
    const revealed = vi.fn()
    shared.scrollIntoView = revealed // on a phone the graph is wider than its frame
    act(() => shared.focus())
    expect(revealed).toHaveBeenCalledOnce()
    await user.keyboard('{Enter}')
    expect(shared).toHaveAttribute('aria-pressed', 'true')
    const details = screen.getByRole('region', { name: /selected hop/i })
    expect(within(details).getByText('Seen from')).toBeInTheDocument()
    expect(within(details).getByText('Agent agent-1')).toBeInTheDocument()
    await user.keyboard('{Escape}')
    expect(shared).toHaveAttribute('aria-pressed', 'false')
    expect(screen.getByRole('region', { name: 'Where it breaks' })).toBeInTheDocument()
  })

  test('shows traceroute text for each vantage, silent hops included', async () => {
    const user = userEvent.setup()
    renderApp('/path')
    await overlayGraph()
    await user.click(screen.getByRole('button', { name: 'Text' }))
    const text = screen.getByLabelText('Traceroute text for each vantage')
    expect(text).toHaveTextContent('agent-1 → 1.1.1.1 (1.1.1.1)')
    expect(text.textContent).toMatch(/^ 4 {2}\*$/m)
  })

  test('the overlay has no axe violations, before and after a selection', async () => {
    const user = userEvent.setup()
    const { container } = renderApp('/path')
    const graph = await overlayGraph()
    expect(await axe(container)).toHaveNoViolations()
    await user.click(
      within(graph).getByRole('button', { name: /hop 192\.0\.2\.9, ae-3\.transit\.example/i }),
    )
    expect(await axe(container)).toHaveNoViolations()
  })
})

describe('path time strip', () => {
  test('steps through rounds and back to the latest', async () => {
    const user = userEvent.setup()
    renderApp('/path')
    await overlayGraph()
    const strip = screen.getByRole('group', { name: 'Rounds' })
    expect(within(strip).getByText(/3 of 3/)).toBeInTheDocument()
    expect(within(strip).getByText(/target reached/)).toBeInTheDocument()
    expect(within(strip).getByRole('button', { name: 'Latest' })).toBeDisabled()

    await user.click(within(strip).getByRole('button', { name: 'Previous round' }))
    expect(await within(strip).findByText(/2 of 3/)).toBeInTheDocument()
    expect(
      within(strip).getByRole('button', { name: /round 2 of 3/i, pressed: true }),
    ).toBeInTheDocument()

    await user.click(within(strip).getByRole('button', { name: 'Latest' }))
    expect(await within(strip).findByText(/3 of 3/)).toBeInTheDocument()
    expect(within(strip).getByRole('button', { name: 'Next round' })).toBeDisabled()
  })

  test('flags a round whose route changed from the round before', async () => {
    renderApp('/path')
    await overlayGraph()
    const strip = screen.getByRole('group', { name: 'Rounds' })
    // The latest round gained a second equal-cost branch at hops 2 and 3.
    expect(within(strip).getByText(/route changed at hops 2, 3/)).toBeInTheDocument()
    expect(
      within(strip).getByRole('button', { name: /round 3 of 3.*route changed at hops 2, 3/i }),
    ).toBeInTheDocument()
    expect(
      within(strip)
        .getByRole('button', { name: /round 2 of 3/i })
        .getAttribute('aria-label'),
    ).not.toMatch(/changed/)
    const legend = screen.getByRole('list', { name: 'Legend' })
    expect(
      within(legend).getByText('Dot over a round: its route changed from the round before'),
    ).toBeInTheDocument()
  })

  test('the legend explains the MPLS mark', async () => {
    renderApp('/path')
    await overlayGraph()
    const legend = screen.getByRole('list', { name: 'Legend' })
    expect(within(legend).getByText(/answered with an MPLS label stack/)).toBeInTheDocument()
  })
})
