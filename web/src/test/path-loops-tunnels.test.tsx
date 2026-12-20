// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import { screen, within } from '@testing-library/react'
import { renderApp } from './renderApp'

// The fixture catalog: edge-dns's second branch crosses an inferred MPLS
// tunnel; api-gw's last trace loops between two transit routers.
const API_GW = '10000000-0000-4000-8000-000000000002'

describe('loops and inferred tunnels on the path graph', () => {
  test('names an inferred MPLS tunnel on the link and where it breaks', async () => {
    renderApp('/path')
    const graph = await screen.findByRole('group', {
      name: /network path to 1\.1\.1\.1 from 2 vantages/i,
    })
    expect(
      within(graph).getByRole('button', {
        name: /hop 10\.0\.2\.2.*reached through an inferred MPLS tunnel/i,
      }),
    ).toBeInTheDocument()
    const breaks = screen.getByRole('region', { name: 'Where it breaks' })
    expect(breaks).toHaveTextContent(
      'Inferred MPLS tunnel between 10.0.0.1 and 10.0.2.2: routers inside it do not show up in a traceroute.',
    )
    expect(breaks).not.toHaveTextContent(/routing loop/i)
    const legend = screen.getByRole('list', { name: 'Legend' })
    expect(
      within(legend).getByText('“MPLS” on a link: inferred MPLS tunnel, hidden routers inside'),
    ).toBeInTheDocument()
    expect(within(legend).queryByText(/routing loop/i)).toBeNull()
  })

  test('names a routing loop at every hop the route comes back', async () => {
    renderApp(`/path?ctx_filter=${encodeURIComponent(`path_test:${API_GW}`)}`)
    const graph = await screen.findByRole('group', {
      name: /network path to api\.example\.com:443 from 1 vantage\b/i,
    })
    expect(
      within(graph).getByRole('button', {
        name: /hop 192\.0\.2\.33.*routing loop: the route from control plane comes back here at hops 3, 5, 7/i,
      }),
    ).toBeInTheDocument()
    const breaks = screen.getByRole('region', { name: 'Where it breaks' })
    expect(breaks).toHaveTextContent(
      'Routing loop: the route from Control plane comes back to 192.0.2.33 at hops 3, 5, 7.',
    )
    expect(breaks).toHaveTextContent(
      'Routing loop: the route from Control plane comes back to 192.0.2.34 at hops 4, 6, 8.',
    )
    expect(breaks).toHaveTextContent('Stopped before the target: Control plane.')
    expect(
      within(screen.getByRole('list', { name: 'Legend' })).getByText(
        'Red link with “loop”: routing loop',
      ),
    ).toBeInTheDocument()
  })
})
