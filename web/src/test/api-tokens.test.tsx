// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import type { Test } from '../api/tests'
import { I18nProvider } from '../i18n/I18nProvider'
import dashboard from '../routes/admin/grafanaDashboard.json'
import { TestAsCode } from '../routes/TestAsCode'
import { testAsCall, testAsTerraform } from '../routes/testCode'
import { tokenSnippets, tokenUseOf } from '../routes/admin/tokenUses'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const at = '2026-12-23T00:15:00Z'
const later = new Date(Date.now() + 86_400_000).toISOString()
const probe: Test = {
  id: '84a4f3df-a503-4ee8-8d80-3679dba2a2ef',
  tenant_id: 't',
  name: 'Édge DNS, "main" ${x}',
  type: 'dns',
  target: 'example.com',
  interval_seconds: 30,
  timeout_seconds: 3,
  enabled: true,
  params: { qtype: 'A', password: 'hunter2' },
  created_at: at,
  updated_at: at,
}

describe('a test as code', () => {
  test('is a Terraform resource that takes the existing test over', () => {
    const code = testAsTerraform(probe)
    expect(code).toContain('to = probectl_test.dge_dns_main_x')
    expect(code).toContain('id = "84a4f3df-a503-4ee8-8d80-3679dba2a2ef"')
    // Terraform must not fill in what looks like a template, nor see a secret.
    expect(code).toContain('name             = "Édge DNS, \\"main\\" $${x}"')
    expect(code).toContain('"qtype" = "A"')
    expect(code).not.toContain('hunter2')
  })

  test('is a call whose body no shell reads', () => {
    const code = testAsCall({ ...probe, name: "it's $(id)" }, 'https://probectl.example.com')
    expect(code).toContain('--data @- "https://probectl.example.com/v1/tests" <<\'JSON\'')
    expect(code).toContain('"name": "it\'s $(id)"')
    expect(code).not.toContain('hunter2')
  })

  test('a name without letters still gives a resource a name', () => {
    expect(testAsTerraform({ ...probe, name: '1.1.1.1' })).toContain('probectl_test.test_1_1_1_1')
    expect(testAsTerraform({ ...probe, name: '測試' })).toContain('resource "probectl_test" "test"')
  })

  test('the dialog switches between the three', async () => {
    render(
      <I18nProvider>
        <MemoryRouter>
          <TestAsCode test={{ ...probe, name: 'edge' }} onClose={() => {}} />
        </MemoryRouter>
      </I18nProvider>,
    )
    const dialog = screen.getByRole('dialog', { name: 'edge as code' })
    expect(within(dialog).getByLabelText('Terraform')).toHaveTextContent('probectl_test')
    await userEvent.selectOptions(within(dialog).getByLabelText('For'), 'The API')
    expect(within(dialog).getByLabelText('The API')).toHaveTextContent('curl -X POST')
    await userEvent.selectOptions(within(dialog).getByLabelText('For'), 'YAML')
    expect(within(dialog).getByLabelText('YAML')).toHaveTextContent('kind: Test')
  })
})

test('the dashboard that the console saves is the one that the repository ships', () => {
  const shipped = readFileSync(
    resolve(__dirname, '../../../deploy/grafana/dashboards/probectl-network.json'),
    'utf8',
  )
  expect(JSON.parse(shipped)).toEqual(dashboard)
  const expressions = dashboard.panels.flatMap((panel) => panel.targets.map((each) => each.expr))
  expect(expressions).toContain('probectl_flow_bits_per_second{by="port"}')
  // The data source takes plain selectors only.
  for (const each of expressions) expect(each).toMatch(/^probectl_[a-z_]+(\{by="[a-z_]+"\})?$/)
})

test('a token is recognized by exactly the rights of its use', () => {
  expect(tokenUseOf(['read'])).toBe('read')
  expect(tokenUseOf(null)).toBe('all')
  expect(tokenUseOf(['test.read', 'agent.read', 'flow.read', 'metrics.read'])).toBe('grafana')
  expect(tokenUseOf(['metrics.read'])).toBeUndefined()
  expect(tokenUseOf(['ai.query', 'read'])).toBe('assistant')
  expect(tokenSnippets('grafana', 'https://p', 't', 'secret')[0].code).toContain(
    'url: https://p/v1/grafana',
  )
  // An AI application asks on a port of its own, which ./server.sh mcp on opens.
  expect(JSON.parse(tokenSnippets('assistant', 'https://p:8443', 't', 'secret')[0].code)).toEqual({
    mcpServers: {
      probectl: {
        type: 'http',
        url: 'https://p:9444/',
        headers: { Authorization: 'Bearer secret' },
      },
    },
  })
})

describe('Admin > Identity & access > API tokens', () => {
  let tokens: Record<string, unknown>[]
  let created: Record<string, unknown> | undefined
  const token = 'one-time' + '-value'

  beforeEach(() => {
    tokens = [
      { id: 'k1', name: 'nightly', scopes: ['read'], last_used_at: at, expires_at: later },
      { id: 'k2', name: 'old', scopes: [], expires_at: later, revoked_at: at },
      { id: 'k3', name: 'odd', scopes: ['cost.read'], expires_at: later },
      { id: 'k4', name: 'past', scopes: [], expires_at: '2020-01-01T00:00:00Z' },
    ]
    created = undefined
    const fallback = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        if (path === '/v1/api-tokens' && init?.method === 'POST') {
          created = JSON.parse(String(init.body)) as Record<string, unknown>
          return jsonResponse({ id: 'k9', ...created, expires_at: at, token }, 201)
        }
        if (path === '/v1/api-tokens') return jsonResponse({ items: tokens })
        if (path === '/v1/api-tokens/k1' && init?.method === 'DELETE') {
          tokens = tokens.filter((each) => each.id !== 'k1')
          return jsonResponse({ revoked: true, id: 'k1' })
        }
        return fallback(input, init)
      }),
    )
  })
  afterEach(() => vi.unstubAllGlobals())
  const open = (permissions = ['security.keys', 'directory.read']) =>
    renderApp('/admin?section=identity', { me: { tenant_id: 't-7', permissions } })

  test('lists what each token may do, and revokes one', async () => {
    const user = userEvent.setup()
    open()
    const table = await screen.findByRole('table', { name: 'API tokens' })
    expect(within(table).getByRole('row', { name: /nightly/ })).toHaveTextContent('read everything')
    expect(within(table).getByRole('row', { name: /odd/ })).toHaveTextContent('cost.read')
    expect(within(table).queryByText('old')).toBeNull()
    expect(within(table).queryByText('past')).toBeNull()
    expect(screen.getByText('1 expired tokens are not shown.')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Actions for nightly' }))
    await user.click(within(table).getByRole('menuitem', { name: 'Revoke' }))
    const confirm = await screen.findByRole('dialog', { name: 'Revoke nightly?' })
    await user.click(within(confirm).getByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(within(table).queryByText('nightly')).toBeNull())
  })

  test('makes a token that can do no more than its use needs, and shows how to use it', async () => {
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: 'Create a token' }))
    const dialog = await screen.findByRole('dialog', { name: 'Create a token' })
    await user.click(within(dialog).getByRole('button', { name: 'Create a token' }))
    expect(within(dialog).getByText('Give it a name.')).toBeInTheDocument()
    await user.selectOptions(within(dialog).getByLabelText('What is it for?'), 'Grafana')
    await user.type(within(dialog).getByLabelText('Name'), 'wall board')
    await user.click(within(dialog).getByRole('button', { name: 'Create a token' }))
    const made = await screen.findByRole('dialog', { name: 'Your new token' })
    expect(created).toEqual({
      name: 'wall board',
      scopes: ['metrics.read', 'flow.read', 'test.read', 'agent.read'],
      expires_in_hours: 2160,
    })
    expect(within(made).getByLabelText('Token')).toHaveTextContent(token)
    // The steps are for Grafana's own form; the address is the one that Grafana can reach.
    const address = within(made).getByLabelText('Address of this server')
    await user.clear(address)
    await user.type(address, 'https://localhost:8443')
    expect(within(made).getByText(/works only on this computer/)).toBeInTheDocument()
    await user.clear(address)
    await user.type(address, 'https://noc.example')
    expect(within(made).getByLabelText(/as the Prometheus server URL/)).toHaveTextContent(
      'https://noc.example/v1/grafana',
    )
    expect(within(made).getByLabelText(/choose Add header/)).toHaveTextContent('Authorization')
    expect(within(made).getByLabelText(/holds the token/)).toHaveTextContent(`Bearer ${token}`)
    const file = within(made).getByLabelText(/provisioning\/datasources/)
    expect(file).toHaveTextContent('url: https://noc.example/v1/grafana')
    expect(file).toHaveTextContent(`httpHeaderValue1: Bearer ${token}`)
    const saved: Blob[] = []
    vi.stubGlobal(
      'URL',
      Object.assign(URL, {
        createObjectURL: (blob: Blob) => (saved.push(blob), 'blob:dashboard'),
        revokeObjectURL: () => undefined,
      }),
    )
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
    await user.click(within(made).getByRole('button', { name: 'Save the dashboard' }))
    expect(click).toHaveBeenCalledOnce()
    expect(JSON.parse(await saved[0].text())).toEqual(dashboard)
    click.mockRestore()
    await user.click(within(made).getByRole('button', { name: 'Done' }))
    expect(screen.queryByText(token)).toBeNull()
  })

  const maker = [
    'security.keys',
    'directory.read',
    'test.read',
    'test.write',
    'alert.read',
    'agent.read',
    'tags.write',
    'test.allow_private',
  ]

  // A pipeline could not be given what it needs: no use had the right to tag, and none to ask private addresses.
  test('gives a token for Terraform the rights that its maker has, and says where the provider is', async () => {
    const user = userEvent.setup()
    open(maker)
    await user.click(await screen.findByRole('button', { name: 'Create a token' }))
    const dialog = await screen.findByRole('dialog', { name: 'Create a token' })
    await user.type(within(dialog).getByLabelText('Name'), 'pipeline')
    await user.selectOptions(within(dialog).getByLabelText('What is it for?'), 'terraform')
    await user.click(
      within(dialog).getByRole('checkbox', { name: /addresses inside your network/ }),
    )
    await user.click(within(dialog).getByRole('button', { name: 'Create a token' }))
    const made = await screen.findByRole('dialog', { name: 'Your new token' })
    expect(created?.scopes).toEqual([
      'test.read',
      'test.write',
      'alert.read',
      'agent.read',
      'tags.write',
      'test.allow_private',
    ])
    expect(within(made).getByLabelText(/in no registry/)).toHaveTextContent(
      'terraform init -plugin-dir="$mirror"',
    )
  })

  test('gives a token exactly the rights that were chosen', async () => {
    const user = userEvent.setup()
    open(maker)
    await user.click(await screen.findByRole('button', { name: 'Create a token' }))
    const dialog = await screen.findByRole('dialog', { name: 'Create a token' })
    await user.type(within(dialog).getByLabelText('Name'), 'gate')
    await user.selectOptions(within(dialog).getByLabelText('What is it for?'), 'custom')
    await user.click(within(dialog).getByRole('button', { name: 'Create a token' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Choose at least one right.')
    expect(created).toBeUndefined()
    const sees = within(within(dialog).getByRole('group', { name: 'It can see' }))
    const does = within(within(dialog).getByRole('group', { name: 'It can do' }))
    expect(sees.queryByRole('checkbox', { name: 'incident.read' })).toBeNull() // its maker may not either
    await user.click(sees.getByRole('checkbox', { name: 'test.read' }))
    await user.click(does.getByRole('checkbox', { name: 'tags.write' }))
    await user.click(does.getByRole('checkbox', { name: 'test.write' }))
    await user.click(does.getByRole('checkbox', { name: 'test.write' }))
    await user.click(within(dialog).getByRole('button', { name: 'Create a token' }))
    await screen.findByRole('dialog', { name: 'Your new token' })
    expect(created?.scopes).toEqual(['test.read', 'tags.write'])
  })

  test('says who can make one to those who cannot', async () => {
    open(['directory.read'])
    expect(await screen.findByRole('heading', { name: 'API tokens' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Create a token' })).toBeNull()
  })
})
