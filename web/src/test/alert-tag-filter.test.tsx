// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { AuthContext, type AuthContextValue } from '../auth/AuthProvider'
import { I18nProvider } from '../i18n/I18nProvider'
import { MemoryRouter } from 'react-router-dom'
import { ToastProvider } from '../components'
import { TimeProvider } from '../time/TimeProvider'
import type { AlertRule, AlertTagFilterState } from '../api/alerts'
import type { FlowQueryFilterGroup } from '../api/flowExplorer'
import { AlertTagFilterDialog } from '../routes/AlertTagFilterDialog'
import { jsonResponse } from './fetchStub'

const ruleID = '11111111-1111-4111-8111-111111111111'
const tagID = '22222222-2222-4222-8222-222222222222'
const revision = '9007199254740993'
const wide = '🌐'.repeat(24000)
const grants = ['alert.read', 'alert.write', 'tags.read', 'test.read', 'metrics.read']

function identity(tenantID = 'tenant-a', permissions = grants): AuthContextValue {
  return {
    tenant: { id: tenantID, name: tenantID, slug: tenantID },
    user: { id: `user-${tenantID}`, name: 'Operator', email: 'operator@example.test' },
    tenants: [],
    permissions,
    switchTenant: vi.fn(),
    signOut: vi.fn(),
  }
}

function fixture(tenant: string, filter: FlowQueryFilterGroup): AlertTagFilterState {
  return {
    rule_id: ruleID,
    has_tag_filter: true,
    tag_filter: {
      version: 1,
      target_kind: 'test',
      owner_user_id: `user-${tenant}`,
      tag_revision: revision,
      as_of: '2026-11-03T00:00:00Z',
      tag_ids: { 'tag.customer': tagID },
      filter,
    },
    editor: {
      tag_revision: revision,
      as_of: '2026-11-03T01:00:00Z',
      fields: [
        {
          name: 'tag.customer',
          tag_id: tagID,
          type: 'text',
          operators: ['eq', 'ne', 'regex', 'not_regex'],
        },
      ],
      limits: {
        max_group_entries: 250,
        max_expanded_conditions: 1000,
        max_filter_depth: 5,
        max_regex_bytes: 1024,
        max_values_per_predicate: 1000,
        max_value_bytes: 65536,
        grammar_bytes: 2 << 20,
      },
    },
  }
}

const nested: FlowQueryFilterGroup = {
  match: 'all',
  groups: [
    { conditions: [{ field: 'tag.customer', op: 'eq', values: [wide] }] },
    {
      mode: 'exclude',
      conditions: [{ field: 'tag.customer', op: 'regex', values: ['excluded$'] }],
    },
  ],
}

function editor(initial = identity(), hasTagFilter = true) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const onClose = vi.fn()
  const rule = (tenant: string): AlertRule => ({
    id: ruleID,
    tenant_id: tenant,
    name: 'Latency',
    enabled: true,
    metric: 'probectl_probe_duration_seconds',
    type: 'threshold',
    severity: 'warning',
    has_tag_filter: hasTagFilter,
    created_at: '2026-11-03T00:00:00Z',
    updated_at: '2026-11-03T00:00:00Z',
  })
  const view = (auth: AuthContextValue) => (
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <I18nProvider initialLocale="en">
          <AuthContext.Provider value={auth}>
            <TimeProvider>
              <ToastProvider>
                <AlertTagFilterDialog rule={rule(auth.tenant.id)} onClose={onClose} />
              </ToastProvider>
            </TimeProvider>
          </AuthContext.Provider>
        </I18nProvider>
      </QueryClientProvider>
    </MemoryRouter>
  )
  const rendered = render(view(initial))
  return {
    change: (auth: AuthContextValue) => rendered.rerender(view(auth)),
    close: () => rendered.unmount(),
    onClose,
  }
}

function backend() {
  const state: { refuse: boolean; filter?: FlowQueryFilterGroup; empty: boolean } = {
    refuse: false,
    filter: nested,
    empty: false,
  }
  const calls: Array<{ method: string; tenant: string | null; body: unknown }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toMatch(new RegExp(`/v1/alerts/rules/${ruleID}/tag-filter$`))
      const method = init?.method ?? 'GET'
      const tenant = new Headers(init?.headers).get('X-Probectl-Tenant')
      calls.push({ method, tenant, body: init?.body ? JSON.parse(String(init.body)) : undefined })
      if (state.refuse)
        return jsonResponse({ error: { code: 'forbidden', message: 'current read refused' } }, 403)
      if (method === 'DELETE') return new Response(null, { status: 204 })
      if (method === 'PUT') state.filter = JSON.parse(String(init?.body)).filter
      const value = fixture(tenant ?? '', state.filter ?? {})
      if (!state.filter) {
        value.has_tag_filter = false
        delete value.tag_filter
      }
      if (state.empty && value.editor) value.editor.fields = []
      return jsonResponse(value)
    }),
  )
  return { state, calls }
}

test('nested criteria open in the full editor and are saved whole, and a refused read keeps nothing', async () => {
  const { state, calls } = backend()
  const user = userEvent.setup()
  const first = editor()
  const value = await screen.findByLabelText('Condition 1.1.1 value 1')
  expect(value).toHaveValue(wide)
  expect((value as HTMLInputElement).maxLength).toBeGreaterThanOrEqual(wide.length)
  expect(screen.getAllByText(revision).length).toBe(2)
  expect(screen.queryByRole('button', { name: /Add saved filter/ })).toBeNull()
  expect(screen.getByLabelText('Group 1.2 inclusion')).toHaveValue('exclude')
  fireEvent.change(screen.getByLabelText('Condition 1.2.1 value 1'), {
    target: { value: 'changed$' },
  })
  await user.click(screen.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(first.onClose).toHaveBeenCalledOnce())
  expect(screen.getByText('The rule watches the tests with these tags')).toBeInTheDocument()
  const saved = calls.find((call) => call.method === 'PUT')
  expect(saved?.tenant).toBe('tenant-a')
  expect(saved?.body).toEqual({
    target_kind: 'test',
    filter: {
      ...nested,
      groups: [
        nested.groups![0],
        {
          mode: 'exclude',
          conditions: [{ field: 'tag.customer', op: 'regex', values: ['changed$'] }],
        },
      ],
    },
  })
  first.close()
  state.refuse = true
  editor()
  await screen.findByText(/nothing of them is shown any more/)
  expect(screen.queryByDisplayValue(wide)).toBeNull()
  expect(screen.queryByText(revision)).toBeNull()
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  state.refuse = false
  await user.click(screen.getByRole('button', { name: 'Try again' }))
  await screen.findByLabelText('Condition 1.1.1 value 1')
})

test('a first tag is one choice and one value', async () => {
  const { state, calls } = backend()
  state.filter = undefined
  const user = userEvent.setup()
  const { onClose } = editor(identity(), false)
  const value = await screen.findByLabelText('is')
  expect(screen.getByLabelText('Tag')).toHaveDisplayValue('customer')
  // Nothing to stop yet, and nothing to save until the tag has a value.
  expect(screen.queryByRole('button', { name: 'Stop looking at tags' })).toBeNull()
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  await user.type(value, 'shop')
  await user.click(screen.getByRole('button', { name: 'Save' }))
  await waitFor(() => expect(onClose).toHaveBeenCalledOnce())
  expect(calls.filter((call) => call.method === 'PUT').map((call) => call.body)).toEqual([
    {
      target_kind: 'test',
      filter: {
        match: 'all',
        mode: 'include',
        conditions: [{ field: 'tag.customer', op: 'eq', values: ['shop'] }],
      },
    },
  ])
})

test('the short form adds and removes tags and hands them to the full editor', async () => {
  const { state } = backend()
  state.filter = { conditions: [{ field: 'tag.customer', op: 'eq', values: ['shop'] }] }
  const user = userEvent.setup()
  editor()
  expect(await screen.findByLabelText('is')).toHaveValue('shop')
  await user.click(screen.getByRole('button', { name: 'Add another' }))
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  await user.type(screen.getAllByLabelText('is')[1], 'web')
  await user.click(screen.getAllByRole('button', { name: 'Take customer off' })[0])
  expect(screen.getByLabelText('is')).toHaveValue('web')
  expect(screen.getByRole('button', { name: 'Take customer off' })).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'More conditions' }))
  expect(screen.getByLabelText('Condition 1.1 value 1')).toHaveValue('web')
})

test('a writer without metadata reads can explicitly clear without requesting previous criteria', async () => {
  const { calls } = backend()
  const user = userEvent.setup()
  const { onClose } = editor(identity('tenant-a', ['alert.read', 'alert.write']))
  expect(screen.getByText(/To see the tags you need the rights/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'Stop looking at tags' }))
  expect(calls).toHaveLength(0)
  const confirm = await screen.findByRole('dialog', { name: 'Stop looking at tags' })
  await user.click(within(confirm).getByRole('button', { name: 'Stop looking at tags' }))
  await waitFor(() => expect(onClose).toHaveBeenCalledOnce())
  expect(screen.getByText('The rule no longer looks at tags')).toBeInTheDocument()
  expect(calls).toEqual([{ method: 'DELETE', tenant: 'tenant-a', body: undefined }])
  expect(screen.queryByDisplayValue(wide)).toBeNull()
})

test('read-only and empty-vocabulary states cannot submit mutations or invent a field', async () => {
  const { state, calls } = backend()
  const { change } = editor(
    identity(
      'tenant-a',
      grants.filter((key) => key !== 'alert.write'),
    ),
  )
  await screen.findByLabelText('Condition 1.1.1 value 1')
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Stop looking at tags' })).toBeDisabled()
  expect(
    screen.getByLabelText('Condition 1.1.1 value 1').closest('fieldset[disabled]'),
  ).not.toBeNull()
  expect(calls.every((call) => call.method === 'GET')).toBe(true)
  state.empty = true
  change(identity())
  await screen.findByText(/No tag exists yet/)
  expect(screen.getByRole('link', { name: 'Go to the tests' })).toHaveAttribute('href', '/targets')
  expect(screen.queryByRole('button', { name: /Add condition|Add another/ })).toBeNull()
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
})

test('a late response cannot cross tenant, actor or current permission changes', async () => {
  let finish!: (response: Response) => void
  const pending = new Promise<Response>((resolve) => {
    finish = resolve
  })
  vi.stubGlobal(
    'fetch',
    vi.fn(() => pending),
  )
  const { change } = editor()
  await screen.findByText('Reading the tags…')
  const { state, calls } = backend()
  state.filter = { conditions: [{ field: 'tag.customer', op: 'eq', values: ['of tenant b'] }] }
  change(identity('tenant-b'))
  finish(jsonResponse(fixture('tenant-a', nested)))
  await screen.findByDisplayValue('of tenant b')
  expect(screen.queryByDisplayValue(wide)).toBeNull()
  expect(calls.map((call) => call.tenant)).toEqual(['tenant-b'])
  change({
    ...identity('tenant-b'),
    user: { id: 'new-actor', name: 'New actor', email: 'new@example.test' },
  })
  // The new person's own read, not what the one before was shown.
  expect(screen.queryByDisplayValue('of tenant b')).toBeNull()
  await screen.findByDisplayValue('of tenant b')
  expect(calls).toHaveLength(2)
  change(identity('tenant-b', ['alert.read', 'alert.write']))
  expect(screen.queryByDisplayValue('of tenant b')).toBeNull()
  expect(screen.getByText(/To see the tags you need the rights/)).toBeInTheDocument()
  expect(calls).toHaveLength(2)
})
