// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch } from './fetchStub'
import { ADMIN_SECTIONS, adminSection } from '../routes/admin/adminSectionList'

describe('Admin & Settings sub-pages (blind test F8)', () => {
  test('opens on agents, lists every section, and shows one section at a time', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/admin')
    const nav = await screen.findByRole('navigation', { name: 'Admin sections' })
    for (const s of ADMIN_SECTIONS) {
      expect(within(nav).getByRole('link', { name: s.title })).toBeInTheDocument()
    }
    expect(within(nav).getByRole('link', { name: 'Agents & collectors' })).toHaveAttribute(
      'aria-current',
      'page',
    )
    expect(screen.queryByText('Data lifecycle')).not.toBeInTheDocument()
    await userEvent.click(within(nav).getByRole('link', { name: 'Data & retention' }))
    expect(await screen.findByText('Data lifecycle')).toBeInTheDocument()
    expect(within(nav).getByRole('link', { name: 'Data & retention' })).toHaveAttribute(
      'aria-current',
      'page',
    )
  })

  test('the search finds a section by what it contains', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/admin')
    const nav = await screen.findByRole('navigation', { name: 'Admin sections' })
    await userEvent.type(within(nav).getByLabelText('Find a setting'), 'scim')
    expect(within(nav).getAllByRole('link')).toHaveLength(1)
    expect(within(nav).getByRole('link', { name: 'Identity & access' })).toBeInTheDocument()
    await userEvent.clear(within(nav).getByLabelText('Find a setting'))
    await userEvent.type(within(nav).getByLabelText('Find a setting'), 'zzz')
    expect(within(nav).getByText(/No section matches/)).toBeInTheDocument()
  })

  test('an unknown section falls back to agents', () => {
    expect(adminSection('nope')).toBe('fleet')
    expect(adminSection(null)).toBe('fleet')
    expect(adminSection('editions')).toBe('editions')
  })
})
