// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test } from 'vitest'
import { renderApp } from './renderApp'

// Every page was called "probectl", so a screen reader never said which one had opened (WCAG 2.4.2).
test('the title of the browser names the page, and an open incident by its own title', async () => {
  const user = userEvent.setup()
  renderApp('/targets')
  await waitFor(() => expect(document.title).toBe('Targets & Tests · probectl'), {
    timeout: 10_000,
  })
  const nav = screen.getByRole('navigation', { name: 'Primary' })
  await user.click(within(nav).getByRole('link', { name: /^Incidents/ }))
  await waitFor(() => expect(document.title).toBe('Incidents · probectl'), { timeout: 10_000 })

  const list = await screen.findByRole('table', { name: /incidents/i })
  const open = within(within(list).getAllByRole('row')[1]).getAllByRole('button')[0]
  const title = open.textContent ?? ''
  expect(title).not.toBe('')
  await user.click(open)
  await waitFor(() => expect(document.title).toBe(`${title} · probectl`), { timeout: 10_000 })
  await user.click(screen.getByRole('link', { name: 'All incidents' }))
  await waitFor(() => expect(document.title).toBe('Incidents · probectl'))
}, 40_000)
