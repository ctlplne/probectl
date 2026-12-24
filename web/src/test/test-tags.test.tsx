// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const one = (id: string, name: string, target: string) => ({
  id,
  tenant_id: 't',
  name,
  type: 'http',
  target,
  interval_seconds: 60,
  timeout_seconds: 5,
  enabled: true,
  params: {},
  created_at: '2026-12-24T09:00:00Z',
  updated_at: '2026-12-24T09:00:00Z',
})
const shop = one('11111111-1111-4111-8111-111111111111', 'Shop', 'https://shop.example/')
const mail = one('22222222-2222-4222-8222-222222222222', 'Mail', 'https://mail.example/')

/** A control plane that keeps tags as the real one does: a test is missing until it has a network. */
function serve(networks: { context_id: string; site_label: string; vrf_label: string }[] = []) {
  const fallback = defaultFetch()
  const tags = new Map<string, Record<string, string>>()
  const sent: { id: string; body: { tags: Record<string, string>; context_id?: string } }[] = []
  let tests = [shop, mail]
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    const method = init?.method ?? 'GET'
    const body = () => JSON.parse(String(init?.body)) as Record<string, unknown>
    if (path === '/v1/tests' && method === 'GET')
      return Promise.resolve(jsonResponse({ items: tests }))
    if (path === '/v1/tags')
      return Promise.resolve(
        jsonResponse({ items: [{ id: 'k1', key: 'service', tenant_id: 't' }] }),
      )
    if (path === '/v1/entity-contexts') return Promise.resolve(jsonResponse({ items: networks }))
    if (path === '/v1/tags/tests/resolve') {
      const { test_ids } = body() as { test_ids: string[] }
      return Promise.resolve(
        jsonResponse({
          tag_revision: '1',
          as_of: '2026-12-24T10:00:00Z',
          items: test_ids
            .filter((id) => tags.has(id))
            .map((id) => ({
              context_id: 'c1',
              target_kind: 'test',
              target_id: id,
              items: [
                ...Object.entries(tags.get(id)!).map(([key, value]) => ({
                  tag_id: `${id}${key}`,
                  key,
                  value,
                  source: 'manual',
                })),
                { tag_id: `${id}rule`, key: 'site', value: 'hq', source: 'rule' },
              ],
            })),
        }),
      )
    }
    const tagged = /^\/v1\/tests\/([^/]+)\/tags$/.exec(path)
    if (tagged && method === 'PUT') {
      const change = body() as (typeof sent)[number]['body']
      sent.push({ id: tagged[1], body: change })
      if (change.tags.exporter)
        return Promise.resolve(
          jsonResponse({ error: { code: 'bad_request', message: 'that name is taken' } }, 400),
        )
      tags.set(tagged[1], change.tags)
      return Promise.resolve(jsonResponse({ test_id: tagged[1], context_id: 'c1', ...change }))
    }
    const changed = /^\/v1\/tests\/([^/]+)$/.exec(path)
    if (changed && method === 'PUT') {
      const next = body()
      tests = tests.map((test) => (test.id === changed[1] ? { ...test, ...next } : test))
      if (next.target !== shop.target) tags.delete(changed[1]) // it leaves its network
      return Promise.resolve(jsonResponse(tests.find((test) => test.id === changed[1])))
    }
    return fallback(input, init)
  })
  return sent
}

const may = (...more: string[]) => ({
  me: { permissions: ['test.read', 'test.write', 'tags.read', ...more] },
})
const list = async () => within(await screen.findByRole('table', { name: 'Synthetic tests' }))
async function openTags(name: string) {
  const table = await list()
  await userEvent.click(await table.findByRole('button', { name: `Actions for ${name}` }))
  await userEvent.click(await screen.findByRole('menuitem', { name: `Tags of ${name}` }))
  return within(await screen.findByRole('dialog', { name: `Tags of ${name}` }))
}

test('a test gets its first tag, shows it, and is found by it', async () => {
  const sent = serve()
  renderApp('/targets', may('tags.write', 'entities.read'))
  let dialog = await openTags('Shop')
  // One network or none: nobody is asked about networks.
  expect(dialog.queryByLabelText('Which network is the test in?')).toBeNull()
  await userEvent.type(dialog.getByLabelText('Tag'), 'Cost center')
  expect(dialog.getByLabelText('Tag')).toHaveValue('cost_center')
  expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled() // no value yet
  await userEvent.type(dialog.getByLabelText('Value'), 'web')
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  await waitFor(() =>
    expect(sent).toEqual([{ id: shop.id, body: { tags: { cost_center: 'web' } } }]),
  )

  const table = await list()
  const tag = await table.findByRole('button', { name: 'Show the tests with cost_center:web' })
  expect(table.getByRole('button', { name: 'Mail' })).toBeInTheDocument()
  await userEvent.click(tag)
  expect(screen.getByLabelText('Find')).toHaveValue('cost_center:web')
  expect(table.queryByRole('button', { name: 'Mail' })).toBeNull()

  // The command line writes a tag with an equals sign, and an address may hold one too.
  for (const [asked, found] of [
    ['cost_center=web', true],
    ['cost_center=db', false],
    ['https://shop.example/?a=b', false],
  ] as const) {
    await userEvent.clear(screen.getByLabelText('Find'))
    await userEvent.type(screen.getByLabelText('Find'), asked)
    await waitFor(() =>
      expect(screen.queryAllByRole('button', { name: 'Shop' })).toHaveLength(found ? 1 : 0),
    )
  }
  await userEvent.clear(screen.getByLabelText('Find'))

  // The next time the dialog holds it, takes another, and leaves the rule's tag alone.
  dialog = await openTags('Shop')
  expect(dialog.getByText('Also, from rules and imports: site:hq')).toBeInTheDocument()
  await userEvent.type(dialog.getAllByLabelText('Tag')[1], 'exporter')
  await userEvent.type(dialog.getAllByLabelText('Value')[1], 'x')
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  expect(await dialog.findByRole('alert')).toHaveTextContent('that name is taken')
  await userEvent.click(dialog.getByRole('button', { name: 'Take exporter off' }))
  await userEvent.click(dialog.getByRole('button', { name: 'Take cost_center off' }))
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(sent.at(-1)).toEqual({ id: shop.id, body: { tags: {} } }))
})

test('tags stay when a test gets another target', async () => {
  const sent = serve()
  renderApp('/targets', may('tags.write'))
  const dialog = await openTags('Shop')
  await userEvent.type(dialog.getByLabelText('Tag'), 'service')
  await userEvent.type(dialog.getByLabelText('Value'), 'shop')
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  const table = await list()
  await table.findByRole('button', { name: 'Show the tests with service:shop' })
  await userEvent.click(table.getByRole('button', { name: 'Actions for Shop' }))
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Change Shop' }))
  const change = within(await screen.findByRole('dialog', { name: 'Change Shop' }))
  await userEvent.clear(change.getByLabelText('Target'))
  await userEvent.type(change.getByLabelText('Target'), 'https://new.example/')
  await userEvent.click(change.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(sent).toHaveLength(2))
  expect(sent[1]).toEqual({ id: shop.id, body: { tags: { service: 'shop' } } })
})

test('a tenant with several networks is asked which, and a reader cannot tag', async () => {
  const sent = serve([
    { context_id: 'c1', site_label: 'Main', vrf_label: 'default' },
    { context_id: 'c2', site_label: 'Branch', vrf_label: 'default' },
  ])
  const { unmount } = renderApp('/targets', may('tags.write', 'entities.read'))
  const dialog = await openTags('Mail')
  await userEvent.selectOptions(
    await dialog.findByLabelText('Which network is the test in?'),
    'Branch / default',
  )
  await userEvent.type(dialog.getByLabelText('Tag'), 'service')
  await userEvent.type(dialog.getByLabelText('Value'), 'mail')
  await userEvent.click(dialog.getByRole('button', { name: 'Save' }))
  await waitFor(() =>
    expect(sent).toEqual([{ id: mail.id, body: { tags: { service: 'mail' }, context_id: 'c2' } }]),
  )
  unmount()

  serve()
  renderApp('/targets', may())
  const table = await list()
  await userEvent.click(await table.findByRole('button', { name: 'Actions for Mail' }))
  expect(await screen.findByRole('menuitem', { name: /Tags of Mail/ })).toBeDisabled()
})
