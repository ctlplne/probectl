// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import type { Test } from '../api/tests'
import { loneReadings } from '../lib/loneReadings'
import { privateAddressOf } from '../routes/privateTarget'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const refused =
  'sip: dial udp 172.16.0.11:5060: 172.16.0.11 is a private address, and this test may not ask those; an administrator can allow it on the test (allow_private_targets=true)'

const phone = {
  id: '10000000-0000-4000-8000-0000000000aa',
  tenant_id: 't',
  name: 'Office phones',
  type: 'sip',
  target: 'pbx.office.example',
  interval_seconds: 60,
  timeout_seconds: 3,
  params: { transport: 'udp' },
  enabled: true,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  health: {
    state: 'failing',
    agents_failing: 1,
    agents_reporting: 1,
    last_error: refused,
    recent: [],
  },
} as unknown as Test

function backend(tests: Test[]) {
  const fallback = defaultFetch()
  const changes: { path: string; body: Record<string, unknown> }[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/tests' && !init?.method)
      return Promise.resolve(jsonResponse({ items: tests }))
    if (init?.method === 'PUT') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>
      changes.push({ path, body })
      return Promise.resolve(jsonResponse({ ...tests[0], ...body }))
    }
    return fallback(input, init)
  })
  return changes
}

const permissions = ['test.read', 'test.write', 'test.allow_private', 'agent.read']

test('a test that stopped at a private address says so, and an administrator allows it there', async () => {
  const changes = backend([phone])
  const user = userEvent.setup()
  renderApp('/targets', { me: { permissions } })
  const table = await screen.findByRole('table', { name: 'Synthetic tests' })
  expect(
    await within(table).findByText(
      '172.16.0.11 is inside a private network, and this test may not ask those yet.',
    ),
  ).toBeVisible()
  await user.click(within(table).getByRole('button', { name: 'Allow it' }))
  const dialog = await screen.findByRole('dialog', {
    name: 'Let Office phones go inside your network?',
  })
  expect(within(dialog).getByText(/^172\.16\.0\.11 is inside a private network/)).toBeVisible()
  await user.click(within(dialog).getByRole('button', { name: 'Allow it' }))
  await waitFor(() => expect(changes).toHaveLength(1))
  expect(changes[0]).toEqual({
    path: `/v1/tests/${phone.id}`,
    body: {
      name: 'Office phones',
      type: 'sip',
      target: 'pbx.office.example',
      interval_seconds: 60,
      timeout_seconds: 3,
      enabled: true,
      // What belongs to its type stays.
      params: { transport: 'udp', allow_private_targets: 'true' },
    },
  })
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
})

test('nobody who may not allow it is offered to', async () => {
  backend([phone])
  renderApp('/targets', { me: { permissions: ['test.read', 'test.write', 'agent.read'] } })
  const table = await screen.findByRole('table', { name: 'Synthetic tests' })
  expect(await within(table).findByText(/172\.16\.0\.11 is inside a private network/)).toBeVisible()
  expect(within(table).queryByRole('button', { name: 'Allow it' })).toBeNull()
})

test('a test is renamed, slowed down and switched off from its menu', async () => {
  const web = { ...phone, name: 'Shop', type: 'http', target: 'https://shop.example/', params: {} }
  const changes = backend([{ ...web, health: undefined } as unknown as Test])
  const user = userEvent.setup()
  renderApp('/targets', { me: { permissions } })
  await user.click(await screen.findByRole('button', { name: 'Actions for Shop' }))
  await user.click(screen.getByRole('menuitem', { name: 'Change Shop' }))
  const dialog = await screen.findByRole('dialog', { name: 'Change Shop' })
  const fill = async (label: string, value: string) => {
    await user.clear(within(dialog).getByLabelText(label))
    await user.type(within(dialog).getByLabelText(label), value)
  }
  await fill('Name', 'Shop front')
  await fill('Interval (seconds)', '300')
  await user.click(within(dialog).getByLabelText('Run this test'))
  await user.click(within(dialog).getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(changes).toHaveLength(1))
  expect(changes[0].body).toMatchObject({
    name: 'Shop front',
    target: 'https://shop.example/',
    interval_seconds: 300,
    enabled: false,
    params: {},
  })
})

test('the refusal of an agent is understood in its old and its new words', () => {
  expect(privateAddressOf(phone)).toBe('172.16.0.11')
  const old =
    'canary: target 10.0.0.7 is denied by the SSRF guard (private (RFC1918/ULA)); an admin may set allow_private_targets=true on the test (audited)'
  expect(privateAddressOf({ ...phone, health: { ...phone.health!, last_error: old } })).toBe(
    '10.0.0.7',
  )
  expect(privateAddressOf({ ...phone, params: { allow_private_targets: 'true' } })).toBeUndefined()
  expect(
    privateAddressOf({ ...phone, health: { ...phone.health!, last_error: 'timeout' } }),
  ).toBeUndefined()
})

test('a reading without neighbors is drawn as a dot', () => {
  expect(loneReadings([1, null, 2, 3, null, 4])).toEqual([0, 5])
  expect(loneReadings([1, 2, 3])).toBeNull()
})

test('every link to the documentation in the console opens a page that exists', () => {
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
      entry.isDirectory()
        ? entry.name === 'test'
          ? []
          : files(join(dir, entry.name))
        : /\.tsx?$/.test(entry.name) && !entry.name.includes('.test.')
          ? [join(dir, entry.name)]
          : [],
    )
  const lost = files(join(process.cwd(), 'src')).flatMap((file) =>
    [...readFileSync(file, 'utf8').matchAll(/(?:to=|to: |href: )["'](\/docs\/[^"'#?]*)/g)]
      .map((found) => found[1])
      .filter((page) => page !== '/docs/api')
      .map((page) => `${file}: ${page}`),
  )
  expect(lost).toEqual([])
})
