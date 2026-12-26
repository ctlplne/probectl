// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { axe } from 'jest-axe'
import { Providers } from '../App'
import { AppRoutes } from '../routes/AppRoutes'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

const BOARD = '11111111-1111-4111-8111-111111111111'
const board = {
  id: BOARD,
  tenant_id: 't',
  owner_id: 'u-robin',
  name: 'Hallway',
  shared: true,
  layout: {
    window: '1h',
    panels: [{ id: 'a', kind: 'test_state', title: 'How tests are doing now' }],
  },
  created_at: '2026-12-27T07:00:00Z',
  updated_at: '2026-12-27T07:00:00Z',
}
const shop = {
  id: 'shop',
  name: 'Shop',
  type: 'http',
  target: 'https://shop.example',
  interval_seconds: 60,
  enabled: true,
  health: { state: 'passing', agents_reporting: 1, agents_failing: 0, recent: [] },
}
const me = {
  tenant_id: 't',
  tenant_name: 'Corp',
  user_id: 'u-robin',
  email: 'robin@example.com',
  display_name: 'Robin',
  permissions: ['test.read', 'metrics.read'],
}

/** A server that knows one good code. `here` is whom it takes the browser for. */
function serve(here: 'nobody' | 'screen' | 'robin' = 'nobody') {
  const state = { here, up: true, codes: [] as string[] }
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    if (!state.up) throw new TypeError('failed to fetch')
    const path = pathOf(input)
    if (path === '/auth/screen') {
      const { code } = JSON.parse(String(init?.body)) as { code: string }
      state.codes.push(code)
      if (code !== 'ABCD-2345') return jsonResponse({ error: { code: 'unauthorized' } }, 401)
      state.here = 'screen'
      return new Response(null, { status: 204 })
    }
    if (path === '/auth/logout') {
      state.here = 'nobody'
      return new Response(null, { status: 204 })
    }
    if (path === '/v1/me')
      return state.here === 'nobody'
        ? jsonResponse({ error: { code: 'unauthorized' } }, 401)
        : jsonResponse(state.here === 'screen' ? { ...me, screen: { dashboard_id: BOARD } } : me)
    if (state.here === 'nobody') return jsonResponse({ error: { code: 'unauthorized' } }, 401)
    if (path === `/v1/custom-dashboards/${BOARD}`) return jsonResponse(board)
    if (path === '/v1/tests') return jsonResponse({ items: [shop] })
    return base(input, init)
  })
  return state
}

const open = (address: string) =>
  render(
    <Providers initialLocale="en">
      <MemoryRouter initialEntries={[address]}>
        <AppRoutes />
      </MemoryRouter>
    </Providers>,
  )

const go = vi.fn()
beforeEach(() => {
  go.mockReset()
  const { href, origin, protocol, host, pathname, search } = window.location
  vi.stubGlobal('location', {
    ...{ href, origin, protocol, host, pathname, search, hash: '' },
    ...{ assign: go, replace: go, reload: vi.fn() },
  })
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  document.documentElement.style.fontSize = ''
})

test('a screen takes a code, shows its board, and nothing around it', async () => {
  const user = userEvent.setup()
  const server = serve()
  const { container } = open('/screen')
  const code = await screen.findByRole('textbox', { name: 'Code' })
  await waitFor(() => expect(code).toHaveFocus())
  await user.type(code, 'WRONG{Enter}')
  expect(await screen.findByRole('alert')).toHaveTextContent('This code is wrong')
  expect(await axe(container)).toHaveNoViolations()
  await user.clear(code)
  await user.type(code, 'ABCD-2345{Enter}')

  expect(await screen.findByRole('heading', { name: 'Hallway' })).toBeInTheDocument()
  expect(await screen.findByText('Shop')).toBeInTheDocument()
  expect(screen.getByText('Works')).toBeInTheDocument()
  expect(screen.getByText('Corp')).toBeInTheDocument() // whose board it is, always
  expect(screen.queryByRole('navigation')).toBeNull()
  expect(screen.queryByRole('button')).toBeNull()
  expect(server.codes).toEqual(['WRONG', 'ABCD-2345'])
  expect(await axe(container)).toHaveNoViolations()
  // The whole page grows with the screen, and shrinks again when one leaves it.
  expect(document.documentElement.style.fontSize).not.toBe('')
})

test('it says when what it shows is old, and takes a new code when it was switched off', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const server = serve('screen')
  open('/screen')
  expect(await screen.findByRole('heading', { name: 'Hallway' })).toBeInTheDocument()
  expect(screen.queryByRole('alert')).toBeNull()

  server.up = false
  await act(() => vi.advanceTimersByTimeAsync(31_000))
  expect(await screen.findByText(/^No connection\. This is how it was at/)).toBeInTheDocument()
  // What was seen last stays, and says that it is old.
  expect(screen.getByText('Shop')).toBeInTheDocument()
  expect(screen.getByText(/^This could not be refreshed\. It is from/)).toBeInTheDocument()

  server.up = true
  await act(() => vi.advanceTimersByTimeAsync(31_000))
  await waitFor(() => expect(screen.queryByText(/^No connection/)).toBeNull())

  server.here = 'nobody'
  await act(() => vi.advanceTimersByTimeAsync(31_000))
  expect(await screen.findByRole('textbox', { name: 'Code' })).toBeInTheDocument()
  expect(go).not.toHaveBeenCalled() // the company's sign-in has no business on a wall
})

test('whoever goes elsewhere from a screen comes back to its board', async () => {
  serve('screen')
  open('/admin')
  expect(await screen.findByRole('heading', { name: 'Hallway' })).toBeInTheDocument()
})

test('a person who is signed in at the screen has to sign out first', async () => {
  const user = userEvent.setup()
  serve('robin')
  open('/screen')
  expect(
    await screen.findByRole('heading', { name: 'Robin is signed in on this computer' }),
  ).toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Sign out' }))
  expect(await screen.findByRole('textbox', { name: 'Code' })).toBeInTheDocument()
})

test('the board gives out the code to whoever may make credentials', async () => {
  const user = userEvent.setup()
  const base = defaultFetch()
  const asked: unknown[] = []
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === `/v1/custom-dashboards/${BOARD}`) return jsonResponse(board)
    if (path === `/v1/custom-dashboards/${BOARD}/screens`) {
      asked.push(JSON.parse(String(init?.body)))
      return jsonResponse({ code: 'ABCD-2345', code_expires_at: '2026-12-27T08:10:00Z' }, 201)
    }
    return base(input, init)
  })
  renderApp(`/dashboards/custom/${BOARD}`, {
    me: { permissions: ['metrics.read', 'test.read', 'security.keys'] },
  })
  await user.click(await screen.findByRole('button', { name: 'Show on a screen' }))
  const dialog = screen.getByRole('dialog', { name: 'Show on a screen' })
  await user.type(within(dialog).getByLabelText('Name of the screen'), '2nd floor')
  await user.click(within(dialog).getByRole('button', { name: 'Get a code' }))
  expect(await within(dialog).findByText('ABCD-2345')).toBeInTheDocument()
  expect(dialog).toHaveTextContent('/ui/screen')
  expect(dialog).toHaveTextContent('revoke "Screen: 2nd floor"')
  expect(asked).toEqual([{ name: '2nd floor', expires_in_days: 365 }])
})

test('for a meeting, a board fills the screen of whoever is signed in', async () => {
  const user = userEvent.setup()
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
    pathOf(input) === `/v1/custom-dashboards/${BOARD}` ? jsonResponse(board) : base(input, init),
  )
  renderApp(`/dashboards/custom/${BOARD}`, { me: { permissions: ['metrics.read', 'test.read'] } })
  expect(await screen.findByRole('navigation', { name: /primary|main/i })).toBeInTheDocument()
  await screen.findByRole('button', { name: 'Save a snapshot' })
  expect(screen.queryByRole('button', { name: 'Show on a screen' })).toBeNull()
  await user.click(await screen.findByRole('button', { name: 'Full screen' }))
  await screen.findByRole('button', { name: 'Leave full screen' })
  expect(screen.queryByRole('navigation')).toBeNull()
  await user.keyboard('{Escape}')
  expect(await screen.findByRole('button', { name: 'Full screen' })).toBeInTheDocument()
  expect(document.documentElement.style.fontSize).toBe('')
})
