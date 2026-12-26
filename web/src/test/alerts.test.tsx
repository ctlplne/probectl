// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi, beforeEach } from 'vitest'
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { jsonResponse } from './fetchStub'
import type { NotificationChannel } from '../api/sdk.gen'
import type {
  ActiveAlert,
  AlertDependencyWorkflow,
  AlertRule,
  MaintenanceWindow,
} from '../api/alerts'

/** A stateful stub standing in for the S16 backend: rules CRUD + an "engine"
 *  whose silence/ack mutations return engine truth (the UI must render what
 *  the engine answered, never its own derived state). */
function channelNamed(name: string, type: NotificationChannel['type']): NotificationChannel {
  return {
    id: `c-${name}`,
    name,
    type,
    to: 'hooks.example',
    recipients: [],
    has_secret: false,
    incidents: 'none',
    summary: 'none',
    summary_hour: 8,
    summary_time_zone: 'UTC',
    used_by: [],
    created_at: '2026-06-04T11:00:00Z',
    updated_at: '2026-06-04T11:00:00Z',
  }
}

function alertsBackend() {
  const since = '2026-06-04T12:00:00Z'
  const now = Date.now()
  const state = {
    rules: [
      {
        id: 'r1',
        tenant_id: 't',
        name: 'rtt high',
        enabled: true,
        metric: 'probectl_result_rtt_ms',
        type: 'threshold',
        comparison: 'gt',
        threshold: 100,
        for_n: 1,
        severity: 'critical',
        channels: [{ type: 'webhook', url: 'https://hooks.example/alerts', secret: 'top-secret' }],
        created_at: since,
        updated_at: since,
      } as AlertRule,
    ],
    active: [
      {
        fingerprint: 'fp-1',
        evaluation_fingerprint: 'eval:db-series',
        rule_id: 'r1',
        rule_name: 'rtt high',
        severity: 'critical',
        metric: 'probectl_result_rtt_ms',
        labels: { target: 'db', tenant_id: 't' },
        value: 250,
        reason: 'answered in 250 ms on average, more than 100 ms',
        subject: 'Database',
        sentence: 'Database answered in 250 ms on average, more than 100 ms',
        measured_by: 'branch',
        since,
        last_seen_at: since,
      } as ActiveAlert,
      {
        fingerprint: 'fp-2',
        evaluation_fingerprint: 'eval:web-series',
        rule_id: 'r1',
        rule_name: 'rtt high',
        severity: 'warning',
        metric: 'probectl_result_rtt_ms',
        labels: { target: 'web', tenant_id: 't' },
        value: 120,
        reason: 'probectl_result_rtt_ms=120 gt 100',
        since,
        last_seen_at: since,
      } as ActiveAlert,
    ],
    maintenance: [
      {
        id: 'mw-1',
        tenant_id: 't',
        name: 'database patch',
        starts_at: new Date(now - 60_000).toISOString(),
        ends_at: new Date(now + 3_600_000).toISOString(),
        recurrence: '',
        rule_ids: ['r1'],
        match: { target: 'db' },
        reason: 'planned database work',
        created_by: 'operator@probectl.test',
        audit_ref: 'audit:1:maintenance-hash',
        created_at: since,
        updated_at: since,
      } as MaintenanceWindow,
    ],
    oncall: {
      id: 'oncall',
      name: 'On-call + ITSM',
      summary:
        'On-call and ITSM integration is configured with 1 outbound connector(s) and 1 inbound webhook(s)',
      configured: true,
      dispatcher_running: true,
      outbound_configured: true,
      inbound_configured: true,
      outbound_connector_count: 1,
      inbound_webhook_count: 1,
      tls_required: true,
      secrets_redacted: true,
      providers: [{ provider: 'pagerduty', outbound_connector_count: 1, inbound_webhook_count: 0 }],
      outbound: [
        {
          id: 'pagerduty-1',
          provider: 'pagerduty',
          tenant_routed: true,
          endpoint_configured: true,
          endpoint_tls_configured: true,
          endpoint_host: 'events.pagerduty.com',
          credential_configured: true,
          endpoint_secrets_redacted: true,
        },
      ],
      inbound: [
        {
          id: 'snow-a',
          provider: 'servicenow',
          path: '/ingest/itsm/servicenow/snow-a',
          credential_configured: true,
        },
      ],
      supported_providers: ['pagerduty', 'opsgenie', 'slack', 'teams', 'servicenow', 'jira'],
    },
    channels: [channelNamed('NOC', 'slack')],
    channelTests: [] as string[],
    connectorTests: [] as string[],
    workflowDependency: undefined as AlertDependencyWorkflow | undefined,
    workflowOperations: [] as Array<{
      action: 'acknowledged' | 'silenced' | 'unsilenced'
      actor: string
      reason: string
      started_at: string
      expires_at?: string
      delivery_status: string
      audit_ref: string
    }>,
    requests: [] as { method: string; url: string }[],
  }

  const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    state.requests.push({ method, url })
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {}

    if (url.endsWith('/v1/alerts/active') && method === 'GET') {
      return jsonResponse({ items: state.active, evaluator_running: true })
    }
    if (
      url.includes('/v1/alerts/r1/evaluations?fingerprint=eval%3Adb-series') &&
      method === 'GET'
    ) {
      return jsonResponse({
        contract_version: 'probectl.alert-evaluations/v1',
        tag_selection_access: 'available',
        items: [
          {
            contract_version: 'probectl.alert-evaluation/v1',
            fingerprint: 'eval:db-series',
            rule_id: 'r1',
            rule_revision: since,
            state: 'normal',
            observed_at: '2026-06-04T11:58:00Z',
            observed_value: 80,
            expectation: { kind: 'threshold', comparison: 'gt', threshold: 100 },
            breach_count: 0,
            required_breaches: 1,
            reason: 'answered in 80 ms on average',
            labels: { target: 'db' },
          },
          {
            contract_version: 'probectl.alert-evaluation/v1',
            fingerprint: 'eval:db-series',
            rule_id: 'r1',
            rule_revision: since,
            state: 'firing',
            observed_at: since,
            observed_value: 250,
            expectation: { kind: 'threshold', comparison: 'gt', threshold: 100 },
            breach_count: 1,
            required_breaches: 1,
            reason: 'answered in 250 ms on average, more than 100 ms',
            tag_selection: {
              target_kind: 'test',
              tag_revision: '9007199254740993',
              as_of: '2026-06-04T11:59:59Z',
            },

            labels: { target: 'db' },
          },
        ],
        truncated: false,
        limit: 64,
        freshness: 'current',
        latest_at: since,
        evaluator_running: true,
        persistence_running: true,
        retention: { max_per_series: 64, max_per_rule: 256, expires_days: 7 },
      })
    }
    if (url.endsWith('/v1/alerts/active/silence') && method === 'POST') {
      const a = state.active.find((x) => x.fingerprint === body.fingerprint)
      if (!a) return jsonResponse({ error: { code: 'not_found', message: 'no firing alert' } }, 404)
      const mins = Number(body.duration_minutes ?? 0)
      a.silenced_until = mins > 0 ? '2026-06-04T13:00:00Z' : undefined
      state.workflowOperations.push({
        action: mins > 0 ? 'silenced' : 'unsilenced',
        actor: 'dev@probectl.local',
        reason: String(body.reason || 'Operator silence'),
        started_at: '2026-06-04T12:05:00Z',
        ...(mins > 0 ? { expires_at: '2026-06-04T13:00:00Z' } : {}),
        delivery_status: 'not_applicable',
        audit_ref: `audit:${state.workflowOperations.length + 2}:silence-hash`,
      })
      return jsonResponse({
        ...a,
        persistence_running: true,
        operation_actor: 'dev@probectl.local',
        operation_reason: body.reason,
        operation_started_at: '2026-06-04T12:05:00Z',
      })
    }
    if (url.endsWith('/v1/alerts/active/ack') && method === 'POST') {
      const a = state.active.find((x) => x.fingerprint === body.fingerprint)
      if (!a) return jsonResponse({ error: { code: 'not_found', message: 'no firing alert' } }, 404)
      a.acked_by = 'dev@probectl.local' // the ENGINE decides who acked (server-side principal)
      a.acked_at = '2026-06-04T12:05:00Z'
      state.workflowOperations.push({
        action: 'acknowledged',
        actor: 'dev@probectl.local',
        reason: String(body.reason || 'Investigation accepted'),
        started_at: '2026-06-04T12:05:00Z',
        delivery_status: 'not_applicable',
        audit_ref: `audit:${state.workflowOperations.length + 2}:ack-hash`,
      })
      return jsonResponse({
        ...a,
        persistence_running: true,
        operation_actor: 'dev@probectl.local',
        operation_reason: body.reason,
        operation_started_at: '2026-06-04T12:05:00Z',
      })
    }
    if (url.includes('/v1/alerts/active/fp-1/workflow') && method === 'GET') {
      return jsonResponse({
        alert: state.active[0],
        dependency: state.workflowDependency,
        operations: state.workflowOperations,
        incident: {
          id: 'inc-alert',
          tenant_id: 't',
          status: 'open',
          severity: 'critical',
          title: 'rtt high firing',
          target: 'db',
          started_at: since,
          last_seen_at: since,
          signal_count: 1,
        },
        deliveries: [
          {
            connector: 'pagerduty',
            external_ref: 'PD-123',
            status: 'open',
            created_at: since,
            updated_at: since,
            receipt_ref: 'connector:pagerduty:PD-123',
          },
        ],
        evaluator_running: true,
        persistence_running: true,
        connector_running: true,
      })
    }
    if (url.endsWith('/v1/incidents') && method === 'GET') {
      return jsonResponse({
        items: [
          {
            id: 'inc-alert',
            tenant_id: 't',
            status: 'open',
            severity: 'critical',
            title: 'rtt high firing',
            target: 'db',
            started_at: since,
            last_seen_at: since,
            signal_count: 1,
          },
        ],
      })
    }
    if (url.endsWith('/v1/alerts') && method === 'GET') {
      return jsonResponse({ items: state.rules })
    }
    if (url.endsWith('/v1/alerts/maintenance') && method === 'GET') {
      return jsonResponse({ items: state.maintenance, evaluator_running: true })
    }
    if (url.endsWith('/v1/alerts/maintenance') && method === 'POST') {
      const win = {
        ...(body as unknown as MaintenanceWindow),
        id: String(body.id || `mw-${state.maintenance.length + 1}`),
        tenant_id: 't',
        created_at: '2026-06-04T12:10:00Z',
        updated_at: '2026-06-04T12:10:00Z',
        created_by: 'dev@probectl.local',
        audit_ref: `audit:${state.maintenance.length + 10}:maintenance-hash`,
      }
      const idx = state.maintenance.findIndex((w) => w.id === win.id)
      if (idx >= 0) state.maintenance[idx] = win
      else state.maintenance.push(win)
      return jsonResponse(win)
    }
    const maintenanceMatch = url.match(/\/v1\/alerts\/maintenance\/([^/]+)$/)
    if (maintenanceMatch && method === 'DELETE') {
      state.maintenance = state.maintenance.filter((x) => x.id !== maintenanceMatch[1])
      return new Response(null, { status: 204 })
    }
    if (url.endsWith('/v1/notification-channels')) {
      if (method === 'GET') return jsonResponse({ items: state.channels, email_ready: false })
      const { url: address, secret, ...input } = body as { url?: string; secret?: string }
      const added = {
        ...channelNamed('', 'slack'),
        ...input,
        id: `c${state.channels.length + 1}`,
        to: address ? new URL(address).host : '',
        has_secret: Boolean(secret),
      }
      state.channels.push(added)
      return jsonResponse(added, 201)
    }
    const channelMatch = url.match(/\/v1\/notification-channels\/([^/]+)(\/test)?$/)
    if (channelMatch) {
      const channel = state.channels.find((each) => each.id === channelMatch[1])
      if (channelMatch[2]) {
        state.channelTests.push(`${channelMatch[1]} ${String(body.message)}`)
        return jsonResponse({ accepted: true, type: channel?.type }, 202)
      }
      if (method === 'DELETE') {
        state.channels = state.channels.filter((each) => each !== channel)
        return new Response(null, { status: 204 })
      }
      Object.assign(channel!, body)
      return jsonResponse(channel)
    }
    if (url.endsWith('/v1/oncall/status') && method === 'GET') {
      return jsonResponse(state.oncall)
    }
    if (url.endsWith('/v1/oncall/test') && method === 'POST') {
      state.connectorTests.push(String(body.connector_id))
      return jsonResponse(
        {
          accepted: true,
          connector_id: body.connector_id,
          provider: 'pagerduty',
          status: 'triggered',
        },
        202,
      )
    }
    if (url.endsWith('/v1/alerts') && method === 'POST') {
      const rule = {
        ...(body as unknown as AlertRule),
        id: `r${state.rules.length + 1}`,
        tenant_id: 't',
        created_at: '2026-06-04T12:10:00Z',
        updated_at: '2026-06-04T12:10:00Z',
      }
      state.rules.push(rule)
      return jsonResponse(rule, 201)
    }
    if (url.includes('/v1/tests') && method === 'GET') {
      return jsonResponse({
        items: [
          {
            id: '84a4f3df-a503-4ee8-8d80-3679dba2a2ef',
            tenant_id: 't',
            name: 'legacy-tcp',
            type: 'tcp',
            target: '127.0.0.1:1',
            enabled: true,
            created_at: since,
            updated_at: since,
          },
        ],
      })
    }
    const ruleMatch = url.match(/\/v1\/alerts\/(r\d+)$/)
    if (ruleMatch && method === 'PUT') {
      const r = state.rules.find((x) => x.id === ruleMatch[1])
      if (!r) return jsonResponse({ error: { code: 'not_found', message: 'no rule' } }, 404)
      Object.assign(r, body)
      return jsonResponse(r)
    }
    if (ruleMatch && method === 'DELETE') {
      state.rules = state.rules.filter((x) => x.id !== ruleMatch[1])
      return new Response(null, { status: 204 })
    }
    return jsonResponse(
      { error: { code: 'not_found', message: `unstubbed ${method} ${url}` } },
      404,
    )
  }) as unknown as typeof fetch

  return { state, fetcher }
}

/** Opens the menu of a rule's row and gives the item with that name. */
async function ruleAction(rule: string, name: string) {
  const table = await screen.findByRole('table', { name: 'Alert rules' })
  await userEvent.click(within(table).getByRole('button', { name: `Actions for ${rule}` }))
  return within(table).getByRole('menuitem', { name })
}

/** Create rule opens "what do you want to watch"; a custom metric opens the full form. */
async function openCustomRuleForm() {
  await userEvent.click(screen.getByRole('button', { name: 'Create rule' }))
  const chooser = await screen.findByRole('dialog', { name: 'What do you want to watch?' })
  await userEvent.click(within(chooser).getByRole('radio', { name: /a custom metric/i }))
  await userEvent.click(within(chooser).getByRole('button', { name: 'Continue' }))
}

describe('alerting surface (S-FE1)', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  test('opens the current test-tag editor from an owned metric rule', async () => {
    const { fetcher, state } = alertsBackend()
    state.rules = [
      { ...state.rules[0], metric: 'probectl_probe_rtt_avg_ms' },
      { ...state.rules[0], id: 'r2', name: 'port errors', metric: 'probectl_device_if_errors' },
    ]
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: {
        tenant_id: 't',
        permissions: ['alert.read', 'alert.write', 'tags.read', 'test.read', 'metrics.read'],
      },
    })
    // A rule about anything else than a test could never match one.
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for port errors' }))
    expect(await screen.findByRole('menuitem', { name: 'View as YAML' })).toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: 'Only for tests with a tag' })).toBeNull()
    await userEvent.keyboard('{Escape}')
    await userEvent.click(await ruleAction('rtt high', 'Only for tests with a tag'))
    const dialog = await screen.findByRole('dialog', {
      name: 'Which tests does rtt high watch?',
    })
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeInTheDocument()
    expect(state.requests.filter((r) => r.method !== 'GET')).toHaveLength(0)
  })

  test.each([true, false])(
    'loads the cited seasonal incident with incident.read=%s',
    async (allowed) => {
      const { fetcher, state } = alertsBackend()
      const exactIncident = 'seasonal-cited-incident'
      state.active[0].incident_id = exactIncident
      vi.stubGlobal('fetch', fetcher)
      const permissions = allowed ? ['alert.read', 'incident.read'] : ['alert.read']
      renderApp('/alerts', { me: { permissions } })
      const details = await screen.findAllByRole('button', { name: /^Details for / })
      await userEvent.click(details[0])
      await waitFor(() => {
        const requests = state.requests
          .filter(({ url }) => url.includes('/v1/alerts/active/fp-1/workflow'))
          .map(({ url }) => new URL(url, 'https://fixture.invalid').searchParams.get('incident_id'))
        expect(requests).toContain(allowed ? exactIncident : null)
        if (!allowed) expect(requests.every((id) => id === null)).toBe(true)
      })
    },
  )

  test.each(['held', 'pending', 'recheck_required', 'withheld'] as const)(
    'renders the server dependency state %s without inventing a held parent',
    async (stateName) => {
      const { fetcher, state } = alertsBackend()
      const disclosed = stateName === 'held' || stateName === 'pending'
      state.workflowDependency = {
        state: stateName,
        reason: 'Current routing explanation from the server.',
        ...(disclosed
          ? {
              evidence_id: 'source-evidence',
              as_of: '2026-06-04T12:00:00Z',
              fresh_until: '2026-06-04T12:05:00Z',
              causes: [
                {
                  entity_id: 'upstream-node',
                  incident_id: 'verified-upstream',
                  observed_at: '2026-06-04T12:00:00Z',
                  fresh_until: '2026-06-04T12:05:00Z',
                },
              ],
            }
          : {}),
      }
      vi.stubGlobal('fetch', fetcher)
      renderApp('/alerts', { me: { permissions: ['alert.read', 'incident.read'] } })
      await screen.findByRole('table', { name: 'Alert rules' })
      await userEvent.click(screen.getAllByRole('button', { name: /^Details for / })[0])
      const panel = await screen.findByRole('region', { name: 'Notification dependency' })
      expect(within(panel).getByText(stateName.replace(/_/g, ' '))).toBeInTheDocument()
      expect(within(panel).getByText('Collection and detection remain active.')).toBeInTheDocument()
      if (disclosed) {
        const link = within(panel).getByRole('link', {
          name:
            stateName === 'held'
              ? 'Held under upstream incident verified-upstream'
              : 'Current upstream incident verified-upstream',
        })
        expect(link.getAttribute('href')).toContain('verified-upstream')
        expect(within(panel).getByText('Evidence: source-evidence')).toBeInTheDocument()
      } else {
        expect(within(panel).queryByRole('link')).not.toBeInTheDocument()
        expect(within(panel).queryByText(/source-evidence/)).not.toBeInTheDocument()
      }
      expect(state.requests.filter((r) => r.method !== 'GET')).toHaveLength(0)
    },
  )

  test('read-only alert viewers cannot open write forms or send mutations', async () => {
    const { fetcher, state } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read', 'incident.read'] } })
    await screen.findByRole('table', { name: 'Alert rules' })
    expect(screen.getByRole('button', { name: 'Create rule' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Schedule window' })).toBeDisabled()
    const windows = screen.getByRole('table', { name: 'Maintenance windows' })
    expect(within(windows).getByRole('button', { name: 'Edit' })).toBeDisabled()
    expect(within(windows).getByRole('button', { name: 'Delete' })).toBeDisabled()
    expect(within(windows).getByRole('button', { name: 'View as YAML' })).toBeEnabled()
    expect(await ruleAction('rtt high', 'Edit')).toBeDisabled()
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toBeDisabled()
    expect(screen.getByRole('menuitem', { name: 'View as YAML' })).toBeEnabled()
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('button', { name: 'Add a channel' })).not.toBeInTheDocument()
    expect(
      within(screen.getByRole('table', { name: 'Incident connectors' })).getByRole('button', {
        name: 'Test',
      }),
    ).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: 'Create rule' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await userEvent.click(screen.getAllByRole('button', { name: /^Details for / })[0])
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByRole('button', { name: 'Mute' })).toBeDisabled()
    expect(within(dialog).getByRole('button', { name: 'Acknowledge' })).toBeDisabled()
    expect(state.requests.filter((r) => r.method !== 'GET')).toHaveLength(0)
  })

  test.each([
    { permission: 'alert.write', alertEnabled: true, connectorEnabled: false },
    { permission: 'incident.write', alertEnabled: false, connectorEnabled: true },
  ])(
    'keeps $permission separate from other write capabilities',
    async ({ permission, alertEnabled, connectorEnabled }) => {
      const { fetcher } = alertsBackend()
      vi.stubGlobal('fetch', fetcher)
      renderApp('/alerts', { me: { permissions: ['alert.read', 'incident.read', permission] } })
      await screen.findByRole('table', { name: 'Alert rules' })
      const create = screen.getByRole('button', { name: 'Create rule' })
      const connector = within(
        screen.getByRole('table', { name: 'Incident connectors' }),
      ).getByRole('button', { name: 'Test' })
      if (alertEnabled) expect(create).toBeEnabled()
      else expect(create).toBeDisabled()
      if (connectorEnabled) expect(connector).toBeEnabled()
      else expect(connector).toBeDisabled()
    },
  )

  test('lists active alerts (engine truth) and rules; filters by state + severity', async () => {
    const { fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    // Both firing series render with severity badges.
    const table = await screen.findByRole('table', { name: 'Active alerts' })
    expect(within(table).getByText(/^Database answered in 250 ms/)).toBeDefined()
    expect(within(table).getAllByText('rtt high').length).toBe(2)
    expect(within(table).getByText('critical')).toBeDefined()

    // Severity filter narrows to the warning series only.
    await userEvent.selectOptions(
      screen.getByLabelText('Severity', { selector: 'select' }),
      'warning',
    )
    await waitFor(() => {
      const rows = within(screen.getByRole('table', { name: 'Active alerts' })).getAllByRole('row')
      expect(rows.length).toBe(2) // header + 1
    })
    expect(
      within(screen.getByRole('table', { name: 'Active alerts' })).queryByText(/target=db/),
    ).toBeNull()

    // The rules table shows the configured rule.
    expect(
      within(screen.getByRole('table', { name: 'Alert rules' })).getByText('above 100'),
    ).toBeDefined()
  })

  test('shows active maintenance badges and schedules timezone-aware windows', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    const activeTable = await screen.findByRole('table', { name: 'Active alerts' })
    await waitFor(() => {
      expect(within(activeTable).getByText('maintenance')).toBeDefined()
    })
    expect(
      within(screen.getByRole('table', { name: 'Maintenance windows' })).getByText(
        'database patch',
      ),
    ).toBeDefined()

    await userEvent.click(screen.getByRole('button', { name: 'Schedule window' }))
    const dialog = await screen.findByRole('dialog')
    await userEvent.type(within(dialog).getByLabelText('Name'), 'kernel patch')
    fireEvent.change(within(dialog).getByLabelText('Starts at'), {
      target: { value: '2026-06-05T01:00' },
    })
    fireEvent.change(within(dialog).getByLabelText('Ends at'), {
      target: { value: '2026-06-05T02:30' },
    })
    await userEvent.selectOptions(within(dialog).getByLabelText('Time zone'), 'UTC')
    await userEvent.selectOptions(within(dialog).getByLabelText('Recurrence'), 'weekly')
    await userEvent.click(within(dialog).getByRole('checkbox', { name: 'rtt high' }))
    await userEvent.type(within(dialog).getByLabelText('Match labels'), 'target=db')
    await userEvent.type(within(dialog).getByLabelText('Reason'), 'kernel upgrade')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Schedule window' }))

    await waitFor(() => expect(state.maintenance.some((w) => w.name === 'kernel patch')).toBe(true))
    const saved = state.maintenance.find((w) => w.name === 'kernel patch')
    expect(saved).toMatchObject({
      starts_at: '2026-06-05T01:00:00.000Z',
      ends_at: '2026-06-05T02:30:00.000Z',
      recurrence: 'weekly',
      rule_ids: ['r1'],
      match: { target: 'db' },
      reason: 'kernel upgrade',
    })
  })

  test('a window is written and shown in the zone of the page', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write'], time_zone: 'Asia/Kolkata' },
    })
    await screen.findByRole('table', { name: 'Maintenance windows' })
    await userEvent.click(await screen.findByRole('button', { name: 'Schedule window' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText('Time zone')).toHaveValue('Asia/Kolkata')
    await userEvent.type(within(dialog).getByLabelText('Name'), 'night work')
    fireEvent.change(within(dialog).getByLabelText('Starts at'), {
      target: { value: '2026-06-05T01:00' },
    })
    fireEvent.change(within(dialog).getByLabelText('Ends at'), {
      target: { value: '2026-06-05T02:30' },
    })
    await userEvent.click(within(dialog).getByRole('button', { name: 'Schedule window' }))
    await waitFor(() => expect(state.maintenance.some((w) => w.name === 'night work')).toBe(true))
    expect(state.maintenance.find((w) => w.name === 'night work')).toMatchObject({
      starts_at: '2026-06-04T19:30:00.000Z',
      ends_at: '2026-06-04T21:00:00.000Z',
    })
  })

  test('exports alert rules and maintenance windows as redacted YAML', async () => {
    const { fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    await userEvent.click(await ruleAction('rtt high', 'View as YAML'))
    let dialog = await screen.findByRole('dialog', { name: /export as code: rtt high/i })
    expect(dialog).toHaveTextContent('kind: AlertRule')
    expect(dialog).toHaveTextContent('url: "https://hooks.example/alerts"')
    expect(dialog).toHaveTextContent('secret: <redacted-by-probectl>')
    expect(dialog).not.toHaveTextContent('top-secret')

    await userEvent.click(within(dialog).getByRole('button', { name: /close/i }))

    const maintenanceTable = screen.getByRole('table', { name: 'Maintenance windows' })
    await userEvent.click(within(maintenanceTable).getByRole('button', { name: 'View as YAML' }))
    dialog = await screen.findByRole('dialog', { name: /export as code: database patch/i })
    expect(dialog).toHaveTextContent('kind: MaintenanceWindow')
    expect(dialog).toHaveTextContent('rule_ids:')
    expect(dialog).toHaveTextContent('target: db')
  })

  test('deleting a rule or a maintenance window is gated behind a confirm dialog (WEB-21/G8)', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    // The row Delete only OPENS the gate; a single click deletes nothing.
    await userEvent.click(await ruleAction('rtt high', 'Delete'))
    let dialog = await screen.findByRole('dialog', { name: /delete alert rule rtt high/i })
    await userEvent.click(within(dialog).getByRole('button', { name: /cancel/i }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(
      state.requests.some((r) => /\/v1\/alerts\/r1$/.test(r.url) && r.method === 'DELETE'),
    ).toBe(false)

    // Confirming in the dialog is what actually deletes.
    await userEvent.click(await ruleAction('rtt high', 'Delete'))
    dialog = await screen.findByRole('dialog', { name: /delete alert rule rtt high/i })
    await userEvent.click(within(dialog).getByRole('button', { name: /^delete$/i }))
    await waitFor(() =>
      expect(
        state.requests.some((r) => /\/v1\/alerts\/r1$/.test(r.url) && r.method === 'DELETE'),
      ).toBe(true),
    )
    await waitFor(() =>
      expect(
        within(screen.getByRole('table', { name: 'Alert rules' })).queryByText('rtt high'),
      ).not.toBeInTheDocument(),
    )

    // Maintenance windows are gated identically.
    const maintenanceTable = screen.getByRole('table', { name: 'Maintenance windows' })
    await userEvent.click(within(maintenanceTable).getByRole('button', { name: 'Delete' }))
    dialog = await screen.findByRole('dialog', {
      name: /delete maintenance window database patch/i,
    })
    await userEvent.click(within(dialog).getByRole('button', { name: /^delete$/i }))
    await waitFor(() =>
      expect(
        state.requests.some(
          (r) => /\/v1\/alerts\/maintenance\/[^/]+$/.test(r.url) && r.method === 'DELETE',
        ),
      ).toBe(true),
    )
  })

  test('withheld selection evidence stays absent even when stale fields accompany ordinary receipts', async () => {
    const { fetcher } = alertsBackend()
    vi.stubGlobal('fetch', async (...args: Parameters<typeof fetch>) => {
      const response = await fetcher(...args)
      if (String(args[0]).includes('/evaluations?')) {
        const payload = await response.json()
        payload.tag_selection_access = 'withheld'
        return jsonResponse(payload)
      }
      return response
    })
    renderApp('/alerts', { me: { permissions: ['alert.read'] } })
    await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(screen.getAllByRole('button', { name: /^Details for / })[0])
    const dialog = await screen.findByRole('dialog')
    const timeline = await within(dialog).findByRole('list', {
      name: 'Deterministic evaluation receipts',
    })
    expect(within(timeline).getByText('fired')).toBeDefined()
    expect(within(timeline).queryByText('Metadata revision used')).toBeNull()
    expect(within(timeline).queryByText('9007199254740993')).toBeNull()
    expect(
      within(dialog).getByText(/Which tests a rule picks by their tags is withheld/),
    ).toBeDefined()
  })

  test('says what to check first, and what happened without the checks that changed nothing', async () => {
    const { state, fetcher } = alertsBackend()
    state.active = [{ ...state.active[0], first_check: 'whether the service runs' }]
    vi.stubGlobal('fetch', async (...args: Parameters<typeof fetch>) => {
      const response = await fetcher(...args)
      if (!String(args[0]).includes('/evaluations?')) return response
      const payload = (await response.json()) as { items: Record<string, unknown>[] }
      const fired = payload.items[1]
      const check = (state: string, observed_at: string) => ({ ...fired, state, observed_at })
      const learned = [1, 2, 3].map((minute) => check('warming', `2026-06-04T11:0${minute}:00Z`))
      const steady = check('steady', '2026-06-04T12:01:00Z')
      return jsonResponse({ ...payload, items: [...learned, fired, steady] })
    })
    renderApp('/alerts', { me: { permissions: ['alert.read'] } })
    await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(screen.getAllByRole('button', { name: /^Details for / })[0])
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('What to check first: whether the service runs.')).toBeVisible()
    const steps = within(
      await within(dialog).findByRole('list', { name: 'Deterministic evaluation receipts' }),
    ).getAllByText(/^(learning what is usual|still firing|fired)$/)
    expect(steps.map((step) => step.textContent)).toEqual(['learning what is usual', 'fired'])
    expect(within(dialog).getByText(/, 3 checks$/)).toHaveTextContent(/11:01.* to .*11:03/)
  })

  test('hourly receipts distinguish minute zero from an unavailable minute', async () => {
    const { fetcher } = alertsBackend()
    vi.stubGlobal('fetch', async (...args: Parameters<typeof fetch>) => {
      const response = await fetcher(...args)
      if (!String(args[0]).includes('/evaluations?')) return response
      const payload = await response.json()
      for (const [index, minute] of [0, null].entries()) {
        const receipt = payload.items[index]
        receipt.expectation = {
          kind: 'baseline',
          lower: 5,
          upper: 9,
          seasonal: {
            subject: 'db',
            observed_at: receipt.observed_at,
            calendar: {
              cadence: 'hourly',
              hour: 12,
              weekday: 4,
              minute,
              timezone: 'UTC',
              training_days: ['2026-06-04'],
              training_periods: 3,
            },
            citations: [],
            training_window: {
              start: '2026-06-04T09:00:00Z',
              end: '2026-06-04T11:00:00Z',
              samples: 3,
            },
          },
        }
      }
      return jsonResponse(payload)
    })
    renderApp('/alerts', { me: { permissions: ['alert.read'] } })
    await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(screen.getAllByRole('button', { name: /^Details for / })[0])
    const timeline = await within(await screen.findByRole('dialog')).findByRole('list', {
      name: 'Deterministic evaluation receipts',
    })
    expect(within(timeline).getByText(/Minute 00 each hour UTC/)).toBeInTheDocument()
    expect(within(timeline).getByText(/Hourly band UTC/)).toBeInTheDocument()
  })

  test('silence + acknowledge act through the API and render the ENGINE state', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: {
        permissions: [
          'alert.read',
          'alert.write',
          'incident.read',
          'incident.write',
          'tags.read',
          'test.read',
          'metrics.read',
        ],
      },
    })

    // Open the detail for the db series.
    expect(
      within(await screen.findByRole('table', { name: 'Active alerts' })).getByText(
        /^Database answered in 250 ms/,
      ),
    ).toBeDefined()
    await userEvent.click(screen.getAllByRole('button', { name: /^Details for / })[0])
    const dialog = await screen.findByRole('dialog')
    const timeline = await within(dialog).findByRole('list', {
      name: 'Deterministic evaluation receipts',
    })
    // It starts with what happened, who measured it and what to do next.
    expect(
      within(dialog).getByText('Database answered in 250 ms on average, more than 100 ms.'),
    ).toBeDefined()
    expect(within(dialog).getByText(/measured by branch/)).toBeDefined()
    expect(within(timeline).getByText('fine')).toBeDefined()
    expect(within(timeline).getByText('fired')).toBeDefined()
    expect(within(timeline).getAllByText('fires above 100')).toHaveLength(2)
    expect(within(timeline).getByText('0 of 1')).toBeDefined()
    expect(within(timeline).getByText('1 of 1')).toBeDefined()
    expect(within(timeline).getByText('Metadata revision used')).toBeDefined()
    expect(within(timeline).getByText('9007199254740993')).toBeDefined()
    expect(within(timeline).getByText('Selection as of')).toBeDefined()
    expect(dialog).not.toHaveTextContent('tenant_id')

    // Mute -> the API was called and the UI reflects the engine's answer.
    await userEvent.click(within(dialog).getByRole('button', { name: 'Mute' }))
    await waitFor(() => {
      expect(
        state.requests.some(
          (r) => r.url.endsWith('/v1/alerts/active/silence') && r.method === 'POST',
        ),
      ).toBe(true)
    })
    expect(await within(dialog).findByText(/^Muted until/)).toBeDefined()
    expect(within(dialog).getByRole('button', { name: 'Unmute' })).toBeDefined()

    // Acknowledge -> identity comes from the server response, not the client.
    await userEvent.click(within(dialog).getByRole('button', { name: 'Acknowledge' }))
    expect((await within(dialog).findAllByText(/dev@probectl\.local/)).length).toBeGreaterThan(0)

    // The list reflects engine state after refetch: one muted badge.
    await userEvent.click(within(dialog).getByRole('button', { name: /close/i }))
    await waitFor(() => {
      expect(
        within(screen.getByRole('table', { name: 'Active alerts' })).getByText('muted'),
      ).toBeDefined()
    })
  })

  test('creates an alert rule through the form', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    expect(
      within(await screen.findByRole('table', { name: 'Active alerts' })).getByText(
        /^Database answered in 250 ms/,
      ),
    ).toBeDefined()
    await openCustomRuleForm()
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/probectl_probe_rtt_avg_ms/)).toBeInTheDocument()
    expect(within(dialog).getByText(/dots with underscores/i)).toBeInTheDocument()
    await userEvent.type(within(dialog).getByLabelText('Name'), 'loss high')
    await userEvent.type(within(dialog).getByLabelText('Metric'), 'probectl_result_loss_pct')
    await userEvent.clear(within(dialog).getByLabelText('Threshold'))
    await userEvent.type(within(dialog).getByLabelText('Threshold'), '5')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }))

    await waitFor(() => expect(state.rules.length).toBe(2))
    expect(state.rules[1].name).toBe('loss high')
    expect(state.rules[1].metric).toBe('probectl_result_loss_pct')
    // The new rule appears in the table (cache invalidated -> refetched).
    await waitFor(() => {
      expect(
        within(screen.getByRole('table', { name: 'Alert rules' })).getByText('loss high'),
      ).toBeDefined()
    })
  })

  // F3/F4 (blind test): a rule starts from what to watch, never a metric
  // name, and can page Slack directly.
  test('builds a rule from what to watch and sends it to Slack', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: {
        permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write', 'test.read'],
      },
    })
    await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(screen.getByRole('button', { name: 'Create rule' }))
    const chooser = await screen.findByRole('dialog', { name: 'What do you want to watch?' })
    expect(within(chooser).queryByLabelText('Metric')).not.toBeInTheDocument()
    await userEvent.click(within(chooser).getByRole('radio', { name: /a test fails/i }))
    // Choosing is not continuing: the subject step waits for Continue.
    expect(screen.queryByRole('dialog', { name: 'A test fails' })).not.toBeInTheDocument()
    await userEvent.click(within(chooser).getByRole('button', { name: 'Continue' }))
    const subject = await screen.findByRole('dialog', { name: 'A test fails' })
    await within(subject).findByRole('option', { name: /legacy-tcp/ })
    await userEvent.selectOptions(
      within(subject).getByLabelText('Which test'),
      '84a4f3df-a503-4ee8-8d80-3679dba2a2ef',
    )
    await userEvent.click(within(subject).getByRole('button', { name: 'Continue' }))
    const form = await screen.findByRole('dialog')
    expect(within(form).getByText('Test legacy-tcp fails')).toBeInTheDocument()
    expect(await within(form).findByText('Only for legacy-tcp.')).toBeInTheDocument()
    expect(within(form).queryByLabelText('Metric')).not.toBeInTheDocument()
    await userEvent.click(await within(form).findByRole('checkbox', { name: 'NOC Slack' }))
    await userEvent.click(within(form).getByRole('button', { name: 'Create rule' }))
    await waitFor(() => expect(state.rules.length).toBe(2))
    const created = state.rules[1]
    expect(created.name).toBe('legacy-tcp failing')
    expect(created.metric).toBe('probectl_probe_success')
    expect(created.match).toEqual({ test_id: '84a4f3df-a503-4ee8-8d80-3679dba2a2ef' })
    expect(created.comparison).toBe('lt')
    expect(created.threshold).toBe(1)
    expect(created.channels).toEqual([{ type: 'saved', channel_id: 'c-NOC' }])
    const rules = screen.getByRole('table', { name: 'Alert rules' })
    expect(await within(rules).findByText('NOC')).toBeInTheDocument()
  })

  // G7 (blind test): a test can alert on being slower than its own normal,
  // with no threshold to pick: a one-sided baseline on its duration.
  test('builds a slower-than-usual baseline rule for one test', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })
    await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(screen.getByRole('button', { name: 'Create rule' }))
    const chooser = await screen.findByRole('dialog', { name: 'What do you want to watch?' })
    await userEvent.click(within(chooser).getByRole('radio', { name: /slower than usual/i }))
    await userEvent.click(within(chooser).getByRole('button', { name: 'Continue' }))
    const subject = await screen.findByRole('dialog', { name: 'A test is slower than usual' })
    await within(subject).findByRole('option', { name: /legacy-tcp/ })
    await userEvent.selectOptions(
      within(subject).getByLabelText('Which test'),
      '84a4f3df-a503-4ee8-8d80-3679dba2a2ef',
    )
    await userEvent.click(within(subject).getByRole('button', { name: 'Continue' }))
    const form = await screen.findByRole('dialog')
    expect(
      within(form).getByText('Test legacy-tcp takes clearly longer than its recent normal'),
    ).toBeInTheDocument()
    expect(within(form).getByLabelText<HTMLSelectElement>('Type').value).toBe('baseline')
    expect(within(form).getByLabelText<HTMLSelectElement>('Fires when the value is').value).toBe(
      'gt',
    )
    expect(within(form).queryByLabelText('Threshold')).not.toBeInTheDocument()
    await userEvent.click(within(form).getByRole('button', { name: 'Create rule' }))
    await waitFor(() => expect(state.rules.length).toBe(2))
    const created = state.rules[1]
    expect(created.name).toBe('legacy-tcp slower than usual')
    // How long it takes to connect: the run also waits between the attempts.
    expect(created.metric).toBe('probectl_probe_connect_avg_ms')
    expect(created.type).toBe('baseline')
    expect(created.comparison).toBe('gt')
    expect(created.window).toBe(20)
    expect(created.sensitivity).toBe(3)
    expect(created.match).toEqual({ test_id: '84a4f3df-a503-4ee8-8d80-3679dba2a2ef' })
  })

  // D-61: a trap rule is made in the same form; it has no metric and posts
  // its trap match.
  test('creates an SNMP trap alert rule through the form', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    await screen.findByRole('table', { name: 'Active alerts' })
    await openCustomRuleForm()
    const dialog = await screen.findByRole('dialog')
    await userEvent.type(within(dialog).getByLabelText('Name'), 'uplink down')
    await userEvent.selectOptions(within(dialog).getByLabelText('Type'), 'trap')
    expect(within(dialog).queryByLabelText('Metric')).not.toBeInTheDocument()
    await userEvent.type(within(dialog).getByLabelText('Trap OID'), '.1.3.6.1.6.3.1.1.5.3')
    await userEvent.type(
      within(dialog).getByLabelText('Clear trap OID (optional)'),
      '.1.3.6.1.6.3.1.1.5.4',
    )
    await userEvent.type(within(dialog).getByLabelText('Device address (optional)'), '10.0.0.1')
    await userEvent.type(
      within(dialog).getByLabelText('Varbind OID (optional)'),
      '.1.3.6.1.2.1.2.2.1.1.2',
    )
    await userEvent.type(within(dialog).getByLabelText('Varbind value'), '2')
    await userEvent.clear(within(dialog).getByLabelText('Hold (seconds)'))
    await userEvent.type(within(dialog).getByLabelText('Hold (seconds)'), '600')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }))

    await waitFor(() => expect(state.rules.length).toBe(2))
    const posted = state.rules[1]
    expect(posted.type).toBe('trap')
    expect(posted.trap).toEqual({
      trap_oid: '.1.3.6.1.6.3.1.1.5.3',
      clear_trap_oid: '.1.3.6.1.6.3.1.1.5.4',
      device: '10.0.0.1',
      varbind_oid: '.1.3.6.1.2.1.2.2.1.1.2',
      varbind_value: '2',
      hold_seconds: 600,
    })
    expect(posted.comparison).toBeUndefined()
    await waitFor(() => {
      expect(
        within(screen.getByRole('table', { name: 'Alert rules' })).getByText(
          /trap \.1\.3\.6\.1\.6\.3\.1\.1\.5\.3 .* clear \.1\.3\.6\.1\.6\.3\.1\.1\.5\.4 · hold 600s/,
        ),
      ).toBeDefined()
    })
  })

  test('editing a rule keeps the label match and the channels the form does not show (DPR-291)', async () => {
    const { state, fetcher } = alertsBackend()
    state.rules[0] = {
      ...state.rules[0],
      match: { target: 'db' },
      channels: [
        { type: 'webhook', url: 'https://hooks.example/alerts', secret: '***' },
        { type: 'email', recipients: ['noc@example.com'] },
      ],
    }
    const puts: Record<string, unknown>[] = []
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === 'PUT')
        puts.push(JSON.parse(String(init.body)) as Record<string, unknown>)
      return fetcher(input, init)
    })
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    await userEvent.click(await ruleAction('rtt high', 'Edit'))
    const dialog = await screen.findByRole('dialog')
    expect(
      within(dialog).getByText('Only this rule also sends to: webhook, noc@example.com.'),
    ).toBeInTheDocument()
    expect(within(dialog).getByText('Only for target db.')).toBeInTheDocument()
    await userEvent.clear(within(dialog).getByLabelText('Threshold'))
    await userEvent.type(within(dialog).getByLabelText('Threshold'), '150')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }))

    await waitFor(() => expect(puts.length).toBe(1))
    expect(puts[0]).toMatchObject({
      threshold: 150,
      match: { target: 'db' },
      channels: [
        { type: 'webhook', url: 'https://hooks.example/alerts', secret: '***' },
        { type: 'email', recipients: ['noc@example.com'] },
      ],
    })
  })

  test('configures alert-channel delivery and tests tenant-routed incident connectors with redacted secrets', async () => {
    const { state, fetcher } = alertsBackend()
    state.oncall.outbound.push({
      id: 'halopsa-1',
      provider: 'halopsa',
      tenant_routed: true,
      endpoint_configured: true,
      endpoint_tls_configured: true,
      endpoint_host: 'psa.example.invalid',
      credential_configured: true,
      endpoint_secrets_redacted: true,
    })
    state.oncall.outbound_connector_count = 2
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })

    const connectors = await screen.findByRole('table', { name: 'Incident connectors' })
    const pagerDuty = within(connectors).getByRole('row', { name: /PagerDuty/ })
    const halo = within(connectors).getByRole('row', { name: /HaloPSA/ })
    expect(within(pagerDuty).getByText('current tenant')).toBeDefined()
    expect(within(pagerDuty).getByText('events.pagerduty.com')).toBeDefined()
    expect(within(halo).getByText('current tenant')).toBeDefined()
    expect(within(halo).getByText('psa.example.invalid')).toBeDefined()
    expect(screen.queryByText(/routing-key|secret/i)).toBeNull()

    await userEvent.click(within(pagerDuty).getByRole('button', { name: 'Test' }))
    await waitFor(() => expect(state.connectorTests).toEqual(['pagerduty-1']))

    await openCustomRuleForm()
    const dialog = await screen.findByRole('dialog')
    await userEvent.type(within(dialog).getByLabelText('Name'), 'webhook delivery')
    await userEvent.type(within(dialog).getByLabelText('Metric'), 'probectl_result_loss_pct')
    // A channel can be made on the spot. Its key is typed once and never comes back.
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add a channel' }))
    await userEvent.selectOptions(within(dialog).getByLabelText('Send to'), 'webhook')
    await userEvent.type(within(dialog).getAllByLabelText('Name')[1], 'Desk')
    await userEvent.type(within(dialog).getByLabelText('Address'), 'https://hooks.example/alerts')
    await userEvent.type(
      within(dialog).getByLabelText('Signing key (optional)'),
      'super-' + 'secret',
    )
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save and send a test' }))
    expect(await within(dialog).findByText('The test arrived.')).toBeInTheDocument()
    expect(state.channelTests).toEqual(['c2 test'])
    expect(screen.queryByText('super-secret')).toBeNull()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByRole('checkbox', { name: 'Desk Webhook' })).toBeChecked()

    await userEvent.click(within(dialog).getByRole('button', { name: 'Create rule' }))
    await waitFor(() => expect(state.rules.length).toBe(2))
    expect(state.rules[1].channels).toEqual([{ type: 'saved', channel_id: 'c2' }])
  })

  // Every shipped rule was said to tell nobody, while the person on call heard of each through its incident (DPR-1386).
  test('says who hears of a rule that has no channel of its own', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    state.rules = [
      { ...state.rules[0], id: 'r1', name: 'site down', severity: 'critical', channels: [] },
      { ...state.rules[0], id: 'r2', name: 'a bit slow', severity: 'info', channels: [] },
    ]
    state.channels.push(
      { ...channelNamed('Night duty', 'slack'), incidents: 'warning' },
      { ...channelNamed('Weekly mail', 'email'), incidents: 'none' },
    )
    renderApp('/alerts', { me: { permissions: ['alert.read', 'alert.write'] } })
    const table = await screen.findByRole('table', { name: 'Alert rules' })
    await waitFor(() =>
      expect(within(table).getByText('site down').closest('tr')).toHaveTextContent(
        /Night duty\s*through its incident/,
      ),
    )
    expect(within(table).getByText('site down').closest('tr')).not.toHaveTextContent('Weekly mail')
    expect(within(table).getByText('a bit slow').closest('tr')).toHaveTextContent('nobody')
  })

  test('names what each channel hears and why the last message did not arrive', async () => {
    const { state, fetcher } = alertsBackend()
    state.channels = [
      { ...channelNamed('NOC', 'slack'), incidents: 'warning', used_by: ['rtt high'] },
      {
        ...channelNamed('Pager', 'pagerduty'),
        failed_at: '2026-06-04T12:00:00Z',
        problem: 'the receiver answered with status 502',
      },
    ]
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read', 'alert.write'] } })
    const table = await screen.findByRole('table', { name: 'Notification channels' })
    const noc = within(table).getByRole('row', { name: /NOC/ })
    expect(noc).toHaveTextContent('Rules: rtt high')
    expect(noc).toHaveTextContent('Warning and critical incidents')
    const pager = within(table).getByRole('row', { name: /Pager/ })
    expect(pager).toHaveTextContent('nothing yet: choose it in a rule')
    expect(pager).toHaveTextContent('the receiver answered with status 502')
    await userEvent.click(within(table).getByRole('button', { name: 'Actions for Pager' }))
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Remove' }))
    const confirm = await screen.findByRole('dialog', { name: 'Remove Pager?' })
    await userEvent.click(within(confirm).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(state.channels.map((each) => each.name)).toEqual(['NOC']))
  })

  test('a channel can get a summary, and one can be sent at once', async () => {
    const { state, fetcher } = alertsBackend()
    state.channels = [
      channelNamed('Pager', 'pagerduty'),
      { ...channelNamed('NOC', 'slack'), summary: 'daily' },
    ]
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read', 'alert.write'] } })
    const table = await screen.findByRole('table', { name: 'Notification channels' })
    expect(within(table).getByRole('row', { name: /NOC/ })).toHaveTextContent(
      'a summary every day',
    )
    await userEvent.click(within(table).getByRole('button', { name: 'Actions for NOC' }))
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Send the summary now' }))
    expect(await screen.findByText('The summary arrived.')).toBeInTheDocument()
    expect(state.channelTests).toEqual(['c-NOC summary'])
    // A pager is no place for something to read.
    await userEvent.click(within(table).getByRole('button', { name: 'Actions for Pager' }))
    expect(within(table).queryByRole('menuitem', { name: 'Send the summary now' })).toBeNull()
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog', { name: 'Edit Pager' })
    expect(within(dialog).queryByLabelText(/summary of your network/)).toBeNull()
  })

  test('Dashboards offer a summary by mail', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/dashboards', { me: { permissions: ['metrics.read', 'alert.read', 'alert.write'] } })
    await userEvent.click(await screen.findByRole('button', { name: 'Send me a summary' }))
    const dialog = await screen.findByRole('dialog', { name: 'Send me a summary' })
    await userEvent.type(within(dialog).getByLabelText('Mail addresses'), 'noc@example.com')
    expect(within(dialog).getByLabelText('How often')).toHaveValue('weekly')
    expect(within(dialog).getByLabelText('At')).toHaveDisplayValue('08:00')
    await userEvent.selectOptions(within(dialog).getByLabelText('At'), '17:00')
    expect(within(dialog).queryByLabelText('Also tell it about incidents')).toBeNull()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save and send one now' }))
    expect(await within(dialog).findByText('The summary arrived.')).toBeInTheDocument()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('The summary is on its way')).toBeInTheDocument()
    expect(state.channels.at(-1)).toMatchObject({
      name: 'Summary',
      type: 'email',
      recipients: ['noc@example.com'],
      incidents: 'none',
      summary: 'weekly',
      summary_hour: 17,
    })
  })

  test('asks why an alert fires, and the answer comes without another click', async () => {
    const { fetcher, state } = alertsBackend()
    state.active[0].incident_id = 'inc-db'
    const asked: unknown[] = []
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      if (!String(input).endsWith('/v1/ai/ask')) return fetcher(input, init)
      asked.push(JSON.parse(String(init?.body)))
      return Promise.resolve(jsonResponse({ error: { message: 'no answer here' } }, 503))
    })
    renderApp('/alerts', { me: { permissions: ['alert.read', 'ai.query'] } })
    const table = await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(within(table).getAllByRole('button', { name: /^Actions for/ })[0])
    expect(within(table).queryByRole('menuitem', { name: /^Mute/ })).toBeNull()
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Ask why' }))
    expect(await screen.findByLabelText('Your question')).toHaveValue(
      'Why does "rtt high" fire on Database?',
    )
    await waitFor(() => expect(asked).toHaveLength(1))
    expect(asked[0]).toEqual({
      question: 'Why does "rtt high" fire on Database?',
      subject: { incident_id: 'inc-db' },
    })
  })

  test('an alert about traffic leads to that traffic, for who may read it', async () => {
    const { state, fetcher } = alertsBackend()
    state.active = [{ ...state.active[0], labels: { query_view_id: 'view-7', query_group: 'g' } }]
    vi.stubGlobal('fetch', fetcher)
    const mayRead = renderApp('/alerts', { me: { permissions: ['alert.read', 'flow.read'] } })
    await userEvent.click(await screen.findByRole('button', { name: /^Details for / }))
    const link = await screen.findByRole('link', { name: 'See the traffic' })
    expect(link.getAttribute('href')).toMatch(
      /^\/planes\/flow\?traffic_of=view-7&flow_range=\w+&rule=[\w-]+$/,
    )
    mayRead.unmount()

    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read'] } })
    await userEvent.click(await screen.findByRole('button', { name: /^Details for / }))
    expect(await screen.findByRole('dialog')).toBeVisible()
    expect(screen.queryByRole('link', { name: 'See the traffic' })).not.toBeInTheDocument()
  })

  test('mutes one firing alert for an hour from its row', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read', 'alert.write'] } })
    const table = await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(within(table).getAllByRole('button', { name: /^Actions for/ })[0])
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Mute for an hour' }))
    await waitFor(() => expect(state.active[0].silenced_until).toBeDefined())
    expect(state.active[1].silenced_until).toBeUndefined()
    await userEvent.click(within(table).getAllByRole('button', { name: /^Actions for/ })[0])
    expect(within(table).getByRole('menuitem', { name: 'Unmute' })).toBeInTheDocument()
  })

  test('says which test a rule is for', async () => {
    const { state, fetcher } = alertsBackend()
    const id = '84a4f3df-a503-4ee8-8d80-3679dba2a2ef'
    state.rules = [
      { ...state.rules[0], match: { test_id: id } },
      { ...state.rules[0], id: 'r9', name: 'Any test', match: undefined },
    ]
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      new URL(String(input), 'https://probectl.invalid').pathname === '/v1/tests'
        ? jsonResponse({
            items: [{ id, name: 'Checkout', type: 'http', target: 'https://x.example' }],
          })
        : fetcher(input, init),
    )
    renderApp('/alerts', { me: { permissions: ['alert.read', 'test.read'] } })
    const table = await screen.findByRole('table', { name: 'Alert rules' })
    expect(await within(table).findByText('Only Checkout')).toBeInTheDocument()
    expect(within(table).getAllByText(/^Only /)).toHaveLength(1)
  })

  test('says that an alert is over when it ends under the hand of who acknowledges it', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read', 'alert.write'] } })
    const table = await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(within(table).getAllByRole('button', { name: /^Actions for/ })[0])
    // It recovers between the look and the tap.
    state.active = []
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Acknowledge' }))
    expect(await screen.findByText('It is over already')).toBeInTheDocument()
    expect(await screen.findByText('2 alerts are over')).toBeInTheDocument()
    expect(screen.queryByText('That did not work')).toBeNull()
  })

  test('acknowledges one firing alert from its row, and offers it once', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', { me: { permissions: ['alert.read', 'alert.write'] } })
    const table = await screen.findByRole('table', { name: 'Active alerts' })
    await userEvent.click(within(table).getAllByRole('button', { name: /^Actions for/ })[0])
    await userEvent.click(within(table).getByRole('menuitem', { name: 'Acknowledge' }))
    await waitFor(() => expect(state.active[0].acked_by).toBeDefined())
    expect(await within(table).findByText('acknowledged')).toBeInTheDocument()
    await userEvent.click(within(table).getAllByRole('button', { name: /^Actions for/ })[0])
    expect(within(table).queryByRole('menuitem', { name: 'Acknowledge' })).toBeNull()
  })

  test('tenant scoping: the page renders only what the tenant-scoped API returns and never sends tenant params', async () => {
    const { state, fetcher } = alertsBackend()
    vi.stubGlobal('fetch', fetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })
    expect(
      within(await screen.findByRole('table', { name: 'Active alerts' })).getByText(
        /^Database answered in 250 ms/,
      ),
    ).toBeDefined()

    // The client never selects a tenant — identity is the session, the server
    // scopes (S8a API contract). No tenant_id ever appears in a request URL.
    expect(state.requests.every((r) => !r.url.includes('tenant'))).toBe(true)

    // And the rendered rows are exactly the API's items (no synthesis).
    const rows = within(screen.getByRole('table', { name: 'Active alerts' })).getAllByRole('row')
    expect(rows.length).toBe(1 + state.active.length)
  })

  test('alerting inactive is a persistent page warning with setup docs', async () => {
    const { fetcher } = alertsBackend()
    const offFetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith('/v1/alerts/active') && (init?.method ?? 'GET') === 'GET') {
        return jsonResponse({ items: [], evaluator_running: false })
      }
      return fetcher(input, init)
    }) as unknown as typeof fetch
    vi.stubGlobal('fetch', offFetcher)
    renderApp('/alerts', {
      me: { permissions: ['alert.read', 'alert.write', 'incident.read', 'incident.write'] },
    })
    const warning = await screen.findByRole('alert', { name: /stored rules will not fire/i })
    expect(warning).toHaveTextContent(/no query-capable TSDB backend/i)
    expect(warning).toHaveTextContent(/not evaluated/i)
    expect(
      within(warning).getByRole('link', { name: /open alerting setup docs/i }),
    ).toHaveAttribute('href', '/docs/api#alerting-setup')
    expect(screen.getByRole('table', { name: 'Alert rules' })).toBeDefined()
  })
})
