// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor } from '@testing-library/react'
import { describe, expect, test, vi } from 'vitest'
import { defaultFetch, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

/** DPR-016: a signed-in user with no role sees one clear notice naming the
 * way out; anyone holding a permission never sees it. renderApp serves the
 * signed-in identity (/v1/me), so the fixture is passed through its `me`
 * option rather than by stubbing the identity route. */
describe('no-role notice', () => {
  test('a user with no permissions is told so and shown the bootstrap grant', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/targets', { me: { email: 'new.person@example.test', permissions: [] } })
    const notice = await screen.findByLabelText('Access status')
    expect(notice).toHaveAttribute('role', 'status')
    expect(notice).toHaveTextContent('No role yet')
    expect(notice).toHaveTextContent(/signed in as new\.person@example\.test/)
    expect(notice).toHaveTextContent(/ask a tenant administrator/i)
    // WEB-25: the IdP-supplied email is single-quoted so a hostile value cannot
    // inject shell syntax into the copy-pasteable command.
    expect(notice).toHaveTextContent(
      "probectl-control bootstrap-admin -email 'new.person@example.test'",
    )
  })

  test('a user with no permissions is not called an auditor, and nothing is asked in vain', async () => {
    const asked: string[] = []
    const base = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      asked.push(pathOf(input))
      return base(input, init)
    })
    renderApp('/onboarding', { me: { email: 'new.person@example.test', permissions: [] } })
    expect(await screen.findAllByText('No role yet')).toHaveLength(2)
    expect(screen.queryByText('Auditor read-only')).not.toBeInTheDocument()
    expect(screen.queryByText(/onboarding progress unavailable/i)).not.toBeInTheDocument()
    expect(asked).not.toContain('/v1/onboarding/progress')
    expect(asked).not.toContain('/v1/editions')
  })

  test('a user holding any permission never sees it', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/targets', { me: { permissions: ['test.read'] } })
    await screen.findByRole('main')
    await waitFor(() => expect(screen.queryByLabelText('Access status')).toBeNull())
  })
})
