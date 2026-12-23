// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { AuthContext, type AuthContextValue } from '../auth/AuthProvider'
import { I18nProvider } from '../i18n/I18nProvider'
import { TimeProvider } from '../time/TimeProvider'
import { savedQueryAlertMetric, type AlertQuerySourceInput, type AlertRule } from '../api/alerts'
import { AlertQueryGroupPanel } from '../routes/AlertQueryGroupPanel'
import { AlertQuerySourceDialog } from '../routes/AlertQuerySourceDialog'
import { IncidentFieldReceipt } from '../routes/IncidentFieldReceipt'
import { jsonResponse } from './fetchStub'

const ruleID = '11111111-1111-4111-8111-111111111111'
const viewID = '22222222-2222-4222-8222-222222222222'
const grants = ['alert.read', 'alert.write', 'ai.query', 'flow.read']
const revision = '9007199254740993'
const exact = '18446744073709551617'
function identity(tenant = 'tenant-a', permissions = grants): AuthContextValue {
  return {
    tenant: { id: tenant, name: tenant, slug: tenant },
    user: { id: `user-${tenant}`, name: 'Operator', email: 'operator@example.test' },
    tenants: [],
    permissions,
    switchTenant: vi.fn(),
    signOut: vi.fn(),
  }
}
function fixture(creating = false, inspect = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const close = vi.fn()
  const view = (auth: AuthContextValue) => {
    const rule: AlertRule = {
      id: ruleID,
      tenant_id: auth.tenant.id,
      name: 'Source AS',
      enabled: true,
      metric: savedQueryAlertMetric,
      type: 'threshold',
      comparison: 'gte',
      threshold: 1,
      severity: 'warning',
      created_at: '2026-11-12T00:00:00Z',
      updated_at: '2026-11-12T00:00:00Z',
    }
    return (
      <QueryClientProvider client={client}>
        <I18nProvider initialLocale="en">
          <AuthContext.Provider value={auth}>
            <TimeProvider>
              {inspect ? (
                <AlertQueryGroupPanel
                  alert={{
                    fingerprint: 'firing',
                    evaluation_fingerprint: 'eval',
                    rule_id: ruleID,
                    rule_name: 'Source AS',
                    severity: 'warning',
                    metric: savedQueryAlertMetric,
                    labels: { query_group: 'b'.repeat(64) },
                    value: 1,
                    reason: 'saved-query condition met',
                    since: '2026-11-12T00:00:00Z',
                    last_seen_at: '2026-11-12T00:00:00Z',
                  }}
                />
              ) : (
                <AlertQuerySourceDialog rule={creating ? undefined : rule} onClose={close} />
              )}
            </TimeProvider>
          </AuthContext.Provider>
        </I18nProvider>
      </QueryClientProvider>
    )
  }
  const rendered = render(view(identity()))
  return { close, rerender: (auth: AuthContextValue) => rendered.rerender(view(auth)) }
}
function backend(storedSource?: AlertQuerySourceInput) {
  const calls: Array<{ path: string; method: string; tenant: string | null; body: unknown }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input),
        method = init?.method ?? 'GET',
        tenant = new Headers(init?.headers).get('X-Probectl-Tenant')
      calls.push({
        path,
        method,
        tenant,
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      })
      if (path.includes('/explorer/flow-views')) {
        const item = {
          id: viewID,
          version: revision,
          owner_id: 'owner',
          definition: {
            name: 'Source AS query',
            time: { mode: 'lookback', lookback_seconds: 300 },
            plan: {
              view: 'table',
              group_by: ['src_asn'],
              metrics: [{ measure: 'bytes', calculation: 'total', role: 'primary' }],
            },
          },
        }
        return jsonResponse(path.includes('/flow-views/') ? item : { items: [item] })
      }
      if (path.includes('/query-group?'))
        return jsonResponse({
          kind: 'current_query_group',
          rule_id: ruleID,
          group_key: 'b'.repeat(64),
          view_id: viewID,
          view_version: revision,
          at: '2026-11-12T00:00:00Z',
          from: '2026-11-11T23:55:00Z',
          to: '2026-11-12T00:00:00Z',
          present: true,
          dimensions: { src_asn: tenant === 'tenant-b' ? '64513' : '64512' },
          exact_value: exact,
          condition: {
            mode: 'threshold',
            metric: 'bytes:total',
            comparison: 'gt',
            threshold: '50',
          },
          condition_met: true,
          baseline_initialized: true,
        })
      if (method === 'POST') return jsonResponse({ id: ruleID, name: 'Query alert' }, 201)
      if (method === 'DELETE')
        return jsonResponse({
          rule_id: ruleID,
          configured: false,
          stale_revision: false,
          rule_updated_at: '2026-11-12T00:00:00Z',
        })
      return jsonResponse({
        rule_id: ruleID,
        configured: true,
        stale_revision: storedSource ? storedSource.view_version !== revision : false,
        rule_updated_at: '2026-11-12T00:00:00Z',
        source: storedSource ?? {
          view_id: viewID,
          view_version: revision,
          every_seconds: 60,
          condition: {
            mode: 'threshold',
            metric: 'bytes:total',
            comparison: 'gt',
            threshold: tenant === 'tenant-b' ? '900' : exact,
          },
        },
      })
    }),
  )
  return calls
}

test('saved-query alert creation preserves exact source revision and decimal threshold', async () => {
  const calls = backend(),
    user = userEvent.setup(),
    view = fixture(true)
  await user.type(screen.getByLabelText('Rule name'), 'Query alert')
  await screen.findByRole('option', { name: `Source AS query · revision ${revision}` })
  await user.selectOptions(screen.getByLabelText('Saved query'), viewID)
  await user.selectOptions(screen.getByLabelText('Condition'), 'threshold')
  fireEvent.change(screen.getByLabelText('Exact decimal threshold'), { target: { value: exact } })
  await user.click(screen.getByRole('button', { name: 'Create query alert' }))
  await waitFor(() => expect(view.close).toHaveBeenCalledOnce())
  const saved = calls.find((call) => call.method === 'POST')
  expect(saved?.tenant).toBe('tenant-a')
  expect(saved?.body).toEqual({
    name: 'Query alert',
    query_source: {
      view_id: viewID,
      view_version: revision,
      every_seconds: 60,
      condition: { mode: 'threshold', metric: 'bytes:total', comparison: 'gt', threshold: exact },
    },
  })
})

test('a scheduled field rule uses the pinned comparison and whole source cadence', async () => {
  const calls = backend()
  const user = userEvent.setup()
  const dialog = fixture(true)
  await user.type(screen.getByLabelText('Rule name'), 'New origin')
  await screen.findByRole('option', { name: `Source AS query · revision ${revision}` })
  await user.selectOptions(screen.getByLabelText('Saved query'), viewID)
  await user.selectOptions(screen.getByLabelText('Condition'), 'field_change')
  await user.selectOptions(screen.getByLabelText('Reference window'), 'previous_week')
  fireEvent.change(screen.getByLabelText('Top keys'), { target: { value: '300' } })
  fireEvent.change(screen.getByLabelText('Minimum traffic amount'), { target: { value: exact } })
  expect(screen.getByLabelText('Minimum seconds between reads')).toHaveValue(300)
  await user.click(screen.getByRole('button', { name: 'Create query alert' }))
  await waitFor(() => expect(dialog.close).toHaveBeenCalledOnce())
  expect(calls.find((call) => call.method === 'POST')).toMatchObject({
    tenant: 'tenant-a',
    body: {
      name: 'New origin',
      query_source: {
        view_id: viewID,
        view_version: revision,
        every_seconds: 300,
        condition: {
          mode: 'field_change',
          field: {
            version: revision,
            measure: 'bytes:total',
            mode: 'rank',
            cadence: 'previous_week',
            period_seconds: 300,
            top_keys: 300,
            minimum_rank_change: 1,
            minimum_change: exact,
            secondary_thresholds: [],
          },
        },
      },
    },
  })
})

test('a new DDoS alert defaults to five seconds on a 300-second saved view', async () => {
  const calls = backend()
  const user = userEvent.setup()
  const dialog = fixture(true)
  await user.type(screen.getByLabelText('Rule name'), 'Fast traffic alert')
  await screen.findByRole('option', { name: `Source AS query · revision ${revision}` })
  await user.selectOptions(screen.getByLabelText('Saved query'), viewID)
  await user.selectOptions(screen.getByLabelText('Condition'), 'ddos_assessment')
  expect(screen.getByLabelText('Observation window')).toHaveValue('5')
  expect(screen.getByLabelText('Minimum seconds between reads')).toHaveValue(5)
  await user.type(screen.getByLabelText('Protected prefix'), '192.0.2.0/24')
  await user.type(screen.getByLabelText('Minimum bytes per window'), '1000000')
  await user.type(screen.getByLabelText('Minimum packets per window'), '2500')
  await user.click(screen.getByRole('button', { name: 'Create query alert' }))
  await waitFor(() => expect(dialog.close).toHaveBeenCalledOnce())
  expect(calls.find((call) => call.method === 'POST')).toMatchObject({
    tenant: 'tenant-a',
    body: {
      name: 'Fast traffic alert',
      query_source: {
        view_id: viewID,
        view_version: revision,
        every_seconds: 5,
        condition: {
          mode: 'ddos_assessment',
          ddos: { version: revision, period_seconds: 5, prefix: '192.0.2.0/24' },
        },
      },
    },
  })
})

test('rebinding an existing DDoS alert keeps its explicit window and cadence', async () => {
  const oldRevision = '9007199254740992'
  const ddos = {
    version: oldRevision,
    prefix: '192.0.2.0/24',
    direction: 'ingress' as const,
    period_seconds: 300,
    bytes_floor: '1000000',
    packets_floor: '2500',
    growth_basis_points: 2000,
    vector_share_basis_points: 6000,
    min_observed_records: 2,
    min_observed_addresses: 2,
  }
  const calls = backend({
    view_id: viewID,
    view_version: oldRevision,
    every_seconds: 900,
    condition: { mode: 'ddos_assessment', ddos },
  })
  const user = userEvent.setup()
  fixture()
  await user.click(screen.getByRole('button', { name: 'Load current source' }))
  await user.click(await screen.findByRole('button', { name: `Bind current revision ${revision}` }))
  expect(screen.getByLabelText('Observation window')).toHaveValue('300')
  expect(screen.getByLabelText('Minimum seconds between reads')).toHaveValue(900)
  await user.click(screen.getByRole('button', { name: 'Save current source' }))
  await waitFor(() =>
    expect(calls.find((call) => call.method === 'PUT')).toMatchObject({
      tenant: 'tenant-a',
      body: {
        view_id: viewID,
        view_version: revision,
        every_seconds: 900,
        condition: { mode: 'ddos_assessment', ddos: { ...ddos, version: revision } },
      },
    }),
  )
})

test('a field receipt reuses the original incident link and hides exact values when source access changes', async () => {
  const fingerprint = 'f'.repeat(64)
  const episode = 'a'.repeat(64)
  const change = 'b'.repeat(64)
  const incident = 'incident-with-field-evidence'
  const signal = {
    plane: 'flow',
    kind: 'alert.field_change',
    severity: 'warning' as const,
    title: 'New origin',
    occurred_at: '2026-11-12T00:00:00Z',
    tenant_id: 'tenant-a',
    attributes: {
      rule_id: ruleID,
      'probectl.alert.field.receipt_fingerprint': fingerprint,
      'probectl.alert.field.episode_id': episode,
    },
  }
  const calls = vi.fn(async () =>
    jsonResponse({
      comparison: {
        before: {
          from: '2026-11-11T23:50:00Z',
          to: '2026-11-11T23:55:00Z',
          total_groups: 1,
          source: 'raw',
          resolution_seconds: 1,
        },
        after: {
          from: '2026-11-11T23:55:00Z',
          to: '2026-11-12T00:00:00Z',
          total_groups: 2,
          source: 'raw',
          resolution_seconds: 1,
        },
        changes: [
          {
            key: change,
            kind: 'entered_top_set',
            group: { src_asn: '64512' },
            after: { rank: 1, value: exact, citation: 'original' },
          },
        ],
      },
      signals: [{ change_key: change, episode_id: episode, incident_id: incident }],
    }),
  )
  vi.stubGlobal('fetch', calls)
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const content = (id: string, permissions = grants) => (
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={identity('tenant-a', permissions)}>
        <IncidentFieldReceipt signal={signal} incidentID={id} />
      </AuthContext.Provider>
    </QueryClientProvider>
  )
  const view = render(content(incident))
  expect(calls).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Show exact field evidence' }))
  expect(await screen.findByText(`${exact} · rank 1`)).toBeInTheDocument()
  expect(calls.mock.calls).toHaveLength(1)
  view.rerender(content('wrong-incident'))
  expect(screen.getByText('Field evidence does not match this incident')).toBeInTheDocument()
  expect(screen.queryByText(`${exact} · rank 1`)).toBeNull()
  view.rerender(content(incident, ['alert.read']))
  expect(screen.queryByText(`${exact} · rank 1`)).toBeNull()
  expect(screen.queryByText('Field comparison receipt')).toBeNull()
})

test('saved-query editor clears old tenant criteria and retains write-only explicit removal', async () => {
  const calls = backend(),
    user = userEvent.setup(),
    view = fixture()
  await user.click(screen.getByRole('button', { name: 'Load current source' }))
  expect(await screen.findByLabelText('Exact decimal threshold')).toHaveValue(exact)
  view.rerender(identity('tenant-b'))
  expect(screen.queryByLabelText('Exact decimal threshold')).toBeNull()
  await user.click(screen.getByRole('button', { name: 'Load current source' }))
  expect(await screen.findByLabelText('Exact decimal threshold')).toHaveValue('900')
  expect(
    calls
      .filter((call) => call.path.endsWith('/query-source') && call.method === 'GET')
      .map((call) => call.tenant),
  ).toEqual(['tenant-a', 'tenant-b'])
  view.rerender(identity('tenant-b', ['alert.write']))
  expect(screen.queryByLabelText('Exact decimal threshold')).toBeNull()
  await user.click(screen.getByRole('button', { name: 'Clear source and disable rule' }))
  await user.click(screen.getByRole('button', { name: 'Clear and disable' }))
  await screen.findByText('Source and baseline cleared. The rule is disabled.')
  expect(calls.find((call) => call.method === 'DELETE')?.tenant).toBe('tenant-b')
})

test('current group inspection exposes useful exact facts only in the current tenant scope', async () => {
  const calls = backend(),
    user = userEvent.setup(),
    view = fixture(false, true)
  await user.click(screen.getByRole('button', { name: 'Ask now' }))
  await screen.findByText('64512')
  expect(screen.getByText(exact)).toBeInTheDocument()
  expect(screen.getByText(/^above .*bps, averaged over 5 minutes$/)).toBeInTheDocument()
  expect(screen.getByText(/not what was seen when the alert fired/)).toBeInTheDocument()
  view.rerender(identity('tenant-b'))
  expect(screen.queryByText('64512')).toBeNull()
  await user.click(screen.getByRole('button', { name: 'Ask now' }))
  await screen.findByText('64513')
  expect(
    calls.filter((call) => call.path.includes('/query-group?')).map((call) => call.tenant),
  ).toEqual(['tenant-a', 'tenant-b'])
  view.rerender(identity('tenant-b', ['alert.read']))
  expect(screen.queryByText('64513')).toBeNull()
  expect(screen.queryByRole('button', { name: 'Ask now' })).toBeNull()
})

test('stale saved-query source explicitly rebinds its current exact revision', async () => {
  const currentRevision = '9007199254740994'
  const writes: Array<unknown> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.includes('/explorer/flow-views')) {
        const item = {
          id: viewID,
          version: currentRevision,
          owner_id: 'owner',
          definition: {
            name: 'Source AS query',
            plan: {
              metrics: [
                { measure: 'bytes', calculation: 'total', role: 'primary' },
                { measure: 'packets', calculation: 'rate', role: 'additional' },
              ],
            },
          },
        }
        return jsonResponse(path.includes('/flow-views/') ? item : { items: [item] })
      }
      if (init?.method === 'PUT') writes.push(JSON.parse(String(init.body)))
      return jsonResponse({
        rule_id: ruleID,
        configured: true,
        stale_revision: true,
        rule_updated_at: '2026-11-12T00:00:00Z',
        source: {
          view_id: viewID,
          view_version: revision,
          every_seconds: 60,
          condition: {
            mode: 'threshold',
            metric: 'bytes:total',
            comparison: 'gt',
            threshold: exact,
          },
        },
      })
    }),
  )
  const user = userEvent.setup()
  fixture()
  await user.click(screen.getByRole('button', { name: 'Load current source' }))
  const bind = await screen.findByRole('button', {
    name: `Bind current revision ${currentRevision}`,
  })
  await user.click(bind)
  await user.selectOptions(screen.getByLabelText('Query metric'), 'packets:rate')
  await user.click(screen.getByRole('button', { name: 'Save current source' }))
  await waitFor(() => expect(writes).toHaveLength(1))
  expect(writes[0]).toEqual({
    view_id: viewID,
    view_version: currentRevision,
    every_seconds: 60,
    condition: { mode: 'threshold', metric: 'packets:rate', comparison: 'gt', threshold: exact },
  })
})
