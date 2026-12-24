// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { HopNode, Path, PathSnapshot } from '../api/paths'
import { nothingStandsOut } from '../viz/layout'
import { PathHistoryPanel } from '../viz/PathHistoryPanel'
import { AuthContext } from '../auth/AuthProvider'
import { TimeProvider } from '../time/TimeProvider'
import { I18nProvider } from '../i18n/I18nProvider'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { samplePath } from './pathFixture'

const node = (ip: string, ms: number, more: Partial<HopNode> = {}): HopNode => ({
  ip,
  sent: 3,
  received: 3,
  loss_ratio: 0,
  rtt_min_ms: ms,
  rtt_avg_ms: ms,
  rtt_max_ms: ms,
  ...more,
})
const through = (...hops: HopNode[]): Path => ({
  ...samplePath,
  hops: hops.map((hop, index) => ({ ...samplePath.hops[0], ttl: index + 1, nodes: [hop] })),
  links: [],
})
const calm = through(node('10.0.0.1', 0.2), node('10.0.0.2', 12), node('9.9.9.9', 24))

describe('a path on which nothing is wrong', () => {
  test('is told from one that loses packets, slows down or ends early', () => {
    expect(nothingStandsOut(calm)).toBe(true)
    const silent = node('10.0.0.2', 0, { received: 0, loss_ratio: 1 })
    expect(nothingStandsOut(through(node('10.0.0.1', 1), silent, node('9.9.9.9', 9)))).toBe(true)
    expect(nothingStandsOut({ ...calm, destination_reached: false })).toBe(false)
    expect(nothingStandsOut(through(node('10.0.0.1', 1), node('9.9.9.9', 31)))).toBe(false)
    const lossy = node('10.0.0.2', 2, { received: 2, loss_ratio: 0.33 })
    expect(nothingStandsOut(through(lossy, node('9.9.9.9', 3)))).toBe(false)
    // A router that answers some probes only loses nothing on the way.
    expect(nothingStandsOut(through({ ...lossy, forwarding_loss_ratio: 0 }))).toBe(true)
  })

  test('names no worst hop, and opens on the oldest test', async () => {
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [
              { id: 'a-new', name: 'Newer', created_at: '2026-12-24T10:00:00Z' },
              { id: 'b-old', name: 'First one', created_at: '2026-12-24T09:00:00Z' },
            ].map((t) => ({ type: 'icmp', target: '9.9.9.9', ...t })),
          })
        if (p.endsWith('/path/vantages')) return jsonResponse({ items: [] })
        if (p === '/v1/tests/b-old/path') return jsonResponse(calm)
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    expect(await screen.findByText('Nothing stands out')).toBeInTheDocument()
    expect(screen.getByLabelText('Test')).toHaveDisplayValue('First one')
    expect(screen.queryByText('Worst hop')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Inspect worst hop' })).toBeNull()
  })

  test('two rounds that differ by a breath are the same, and a slower hop is not', () => {
    const round = (id: string, path: Path): PathSnapshot => ({
      id,
      observed_at: '2026-12-24T10:00:00Z',
      path,
    })
    const later = through(
      node('10.0.0.1', 0.21),
      node('10.0.0.2', 14),
      node('9.9.9.9', 60, { loss_ratio: 0 }),
    )
    render(
      <I18nProvider>
        <AuthContext.Provider
          value={{
            tenant: { id: 't', name: 't', slug: 't' },
            user: { id: 'u', name: 'Ada', email: 'ada@example.test' },
            tenants: [],
            permissions: [],
            switchTenant: vi.fn(),
            signOut: vi.fn(),
          }}
        >
          <TimeProvider>
            <PathHistoryPanel
              rounds={[round('new', later), round('old', calm)]}
              selected={round('new', later)}
              comparison={round('old', calm)}
              onSelect={() => {}}
              onCompare={() => {}}
            />
          </TimeProvider>
        </AuthContext.Provider>
      </I18nProvider>,
    )
    const summary = screen.getByRole('status', { name: 'Path comparison summary' })
    expect(summary).toHaveTextContent('2 common')
    expect(summary).toHaveTextContent('1 changed')
  })
})
