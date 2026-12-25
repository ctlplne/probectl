// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { Proposal } from '../api/remediation'

const incident = {
  id: 'inc-1',
  tenant_id: 't',
  status: 'open',
  severity: 'critical',
  title: 'high loss to 192.0.2.10',
  target: '192.0.2.10',
  prefix: '',
  started_at: '2026-01-01T00:00:00Z',
  last_seen_at: '2026-01-01T00:01:00Z',
  signal_count: 2,
  signals: [
    {
      plane: 'network',
      kind: 'alert.firing',
      severity: 'warning',
      title: 'high loss to 192.0.2.10',
      target: '192.0.2.10',
      occurred_at: '2026-01-01T00:00:00Z',
    },
    {
      id: '00000000-0000-4000-8000-000000000002',
      plane: 'bgp',
      kind: 'bgp.possible_hijack',
      severity: 'critical',
      title: 'possible hijack of 192.0.2.0/24',
      target: '192.0.2.0/24',
      attributes: {
        'correlation.state': 'grouped',
        'correlation.parent_incident_id': 'inc-1',
        'correlation.reason': 'within_window_and_shared_target_or_prefix',
        'correlation.match_confidence': '1.00',
        'correlation.confidence_scope': 'deterministic_match_not_root_cause_probability',
        'correlation.freshness_seconds': '60',
      },
      occurred_at: '2026-01-01T00:01:00Z',
    },
  ],
}

function stubIncidents(items: unknown[] = [incident]) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/v1/incidents')) return jsonResponse({ items })
      if (url.endsWith('/v1/incidents/inc-1')) return jsonResponse(incident)
      return jsonResponse({ error: { code: 'not_found', message: 'no route' } }, 404)
    }),
  )
}

describe('unified incident room', () => {
  test('keeps spaces while typing and combines search with status and severity', async () => {
    const user = userEvent.setup()
    stubIncidents()
    renderApp('/incidents?incident_status=open&incident_severity=critical')
    const find = await screen.findByRole('textbox', { name: 'Find' })
    await user.type(find, 'high loss')
    expect(find).toHaveValue('high loss')
    expect(screen.getByRole('combobox', { name: 'Status' })).toHaveValue('open')
    expect(screen.getByRole('combobox', { name: 'Severity' })).toHaveValue('critical')
    expect(
      screen.getAllByRole('button', { name: /high loss to 192\.0\.2\.10/i }).length,
    ).toBeGreaterThan(0)
  })

  test('lists incidents and overlays network + BGP signals on one clock', async () => {
    stubIncidents()
    renderApp('/incidents')

    await screen.findByRole('heading', { name: /incidents/i })
    // The list stands alone; an incident opens on a page of its own, with a way back.
    const open = await screen.findByRole('button', { name: /high loss to 192\.0\.2\.10/i })
    expect(screen.queryByRole('list', { name: /incident evidence on one time axis/i })).toBeNull()
    await userEvent.click(open)
    expect(screen.getByRole('link', { name: 'All incidents' })).toHaveAttribute(
      'href',
      '/incidents',
    )
    expect(screen.queryByRole('table', { name: /incidents by severity/i })).toBeNull()

    // Its unified clock overlays both planes.
    const timeline = await screen.findByRole('list', {
      name: /incident evidence on one time axis/i,
    })
    expect(within(timeline).getByText('network')).toBeInTheDocument()
    expect(within(timeline).getByText('bgp')).toBeInTheDocument()
    // The hijack signal now appears twice by design: as a clock marker's
    // accessible name and as its evidence row.
    expect(screen.getAllByText(/possible hijack/i).length).toBeGreaterThan(0)
    // One line names what recorded nothing, in place of a warning for each.
    expect(
      screen.getByText(
        /No part of this incident came from: Traffic, Devices, Servers and laptops\. That can be a gap/,
      ),
    ).toBeInTheDocument()
  })

  test('names the router that a traffic rule watches', async () => {
    const base = defaultFetch()
    const about = {
      ...incident,
      target: 'query:rule-1:abc',
      signals: [
        {
          ...incident.signals[0],
          plane: 'flow',
          target: 'query:rule-1:abc',
          attributes: { rule_id: 'rule-1', query_view_id: 'rule-view' },
        },
      ],
    }
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/incidents') return jsonResponse({ items: [about] })
      if (path === '/v1/incidents/inc-1') return jsonResponse(about)
      if (path === '/v1/flow-senders')
        return jsonResponse({
          items: [{ address: '198.51.100.1', name: 'hq-edge-1', created_at: '', updated_at: '' }],
          collectors: [],
        })
      if (path === '/v1/explorer/flow-views/rule-view')
        return jsonResponse({
          id: 'rule-view',
          definition: {
            name: 'hq-edge-1 over 500 Kbps',
            plan: {
              filter: {
                mode: 'include',
                match: 'all',
                conditions: [{ field: 'exporter', op: 'eq', values: ['198.51.100.1'] }],
              },
            },
          },
        })
      return base(input, init)
    })
    renderApp('/incidents?incident=inc-1', {
      me: { permissions: ['incident.read', 'ai.query', 'flow.read'] },
    })
    expect(await screen.findByText('hq-edge-1')).toBeInTheDocument()
    expect(screen.queryByText(/query:rule-1/)).toBeNull()
  })

  test('names who measured a finding, and leaves out what does not fit the incident', async () => {
    const base = defaultFetch()
    const [seen] = incident.signals
    const hq = '3a0f0e3b-2f1c-4c3b-9a53-6a0f43d0a111'
    const room = (signal: { [field: string]: unknown; target?: string }) => ({
      ...incident,
      target: signal.target ?? incident.target,
      signals: [{ ...seen, ...signal }],
    })
    const rooms: Record<string, unknown> = {
      'inc-test': room({ attributes: { agent_id: hq } }),
      'inc-traffic': room({ plane: 'flow', title: 'branch over its limit', target: 'query:7:ab' }),
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        if (path === '/v1/agents') return jsonResponse({ items: [{ id: hq, name: 'hq' }] })
        const id = path.match(/^\/v1\/incidents\/(inc-[a-z]+)$/)?.[1]
        return id ? jsonResponse({ ...(rooms[id] as object), id }) : base(input, init)
      }),
    )
    const me = {
      permissions: ['incident.read', 'agent.read', 'test.read', 'test.write', 'metrics.read'],
    }

    const first = renderApp('/incidents?incident=inc-test', { me })
    expect(await screen.findByText('measured by hq')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Run a test now' })).toBeInTheDocument()
    expect(screen.queryByText(hq)).not.toBeInTheDocument()
    first.unmount()

    // Only traffic was counted: a test would not help, and the rule's own name means nothing.
    renderApp('/incidents?incident=inc-traffic', { me })
    expect(
      await screen.findByText(/No part of this incident came from: Tests and paths/),
    ).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Run a test now' })).not.toBeInTheDocument()
    expect(screen.queryByText(/query:7/)).not.toBeInTheDocument()
    expect(screen.queryByText('Target')).not.toBeInTheDocument()
    expect(screen.getByText(/No address, device or service is named/)).toBeVisible()
  })

  test('explains grouping and completes audited ungroup then reversal journey', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    let active = false
    const override = {
      id: '00000000-0000-4000-8000-000000000099',
      tenant_id: 't',
      source_incident_id: 'inc-1',
      detached_incident_id: 'inc-2',
      source_signal_id: '00000000-0000-4000-8000-000000000002',
      plane: 'bgp',
      kind: 'bgp.possible_hijack',
      target: '192.0.2.0/24',
      prefix: '',
      reason: 'route change is independently actionable',
      active: true,
      created_by: 'operator@example.test',
      created_at: '2026-01-01T00:02:00Z',
    }
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      const method = init?.method ?? 'GET'
      if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
      if (path === '/v1/incidents/inc-1' && method === 'GET') {
        return jsonResponse(active ? { ...incident, correlation_overrides: [override] } : incident)
      }
      if (path === '/v1/incidents/inc-1/correlation-overrides' && method === 'POST') {
        active = true
        return jsonResponse(
          { override, detached_incident: { ...incident, id: 'inc-2', signal_count: 1 } },
          201,
        )
      }
      if (
        path === `/v1/incidents/inc-1/correlation-overrides/${override.id}/reverse` &&
        method === 'POST'
      ) {
        active = false
        return jsonResponse({ ...override, active: false, reversed_at: '2026-01-01T00:03:00Z' })
      }
      return base(input, init)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderApp('/incidents?incident=inc-1', {
      me: { permissions: ['incident.read', 'incident.write', 'ai.query'] },
    })

    const routingTable = await screen.findByRole('table', {
      name: /Routing incident evidence/i,
    })
    await user.click(within(routingTable).getByRole('button', { name: /possible hijack/i }))
    expect(
      await screen.findByRole('heading', { name: 'Why it is in this incident' }),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/came close in time to the rest, and names the same target or network/),
    ).toBeInTheDocument()
    expect(screen.getByText(/That says nothing about the cause/)).toBeInTheDocument()
    expect(screen.queryByText(/within_window|deterministic_match/)).not.toBeInTheDocument()

    await user.type(
      screen.getByRole('textbox', { name: 'Why does it belong on its own?' }),
      'route change is independently actionable',
    )
    await user.click(screen.getByRole('button', { name: 'Move it to its own incident' }))
    expect(await screen.findByText(/Moved to an incident of its own/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open that incident' })).toHaveAttribute(
      'href',
      '/incidents?incident=inc-2',
    )
    const createCall = fetchMock.mock.calls.find(
      ([input, init]) =>
        pathOf(input) === '/v1/incidents/inc-1/correlation-overrides' && init?.method === 'POST',
    )
    expect(JSON.parse(String((createCall?.[1] as RequestInit).body))).toEqual({
      signal_id: '00000000-0000-4000-8000-000000000002',
      reason: 'route change is independently actionable',
    })

    await user.type(
      screen.getByRole('textbox', { name: 'Why undo it?' }),
      'operator confirmed regrouping is safe',
    )
    await user.click(screen.getByRole('button', { name: 'Undo the move' }))
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining(`/correlation-overrides/${override.id}/reverse`),
      expect.objectContaining({ method: 'POST' }),
    )
  })

  test('shows an empty state when there are no incidents', async () => {
    stubIncidents([])
    renderApp('/incidents')
    expect(await screen.findByText(/no incidents/i)).toBeInTheDocument()
  })

  test('failed resolve keeps the incident open and shows a danger toast', async () => {
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
        if (path === '/v1/incidents/inc-1' && method === 'GET') return jsonResponse(incident)
        if (path === '/v1/incidents/inc-1' && method === 'PATCH') {
          return jsonResponse(
            { error: { code: 'unavailable', message: 'incident store unavailable' } },
            500,
          )
        }
        if (path === '/v1/remediation/proposals') {
          return jsonResponse(
            { error: { code: 'not_found', message: 'feature not licensed' } },
            404,
          )
        }
        return base(input, init)
      }),
    )
    renderApp('/incidents?incident=inc-1', { me: { permissions: ['incident.write'] } })

    await screen.findByRole('list', { name: /incident evidence on one time axis/i })
    await userEvent.click(screen.getByRole('button', { name: /^resolve$/i }))

    expect(await screen.findByText(/resolve failed/i)).toBeInTheDocument()
    expect(screen.getByText(/incident store unavailable/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^resolve$/i })).toBeInTheDocument()
  })

  test.each([
    ['open', 'resolve'],
    ['resolved', 'reopen incident'],
  ])('read-only incident viewer cannot %s via %s', async (status, action) => {
    const current = { ...incident, status }
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/incidents') return jsonResponse({ items: [current] })
      if (path === '/v1/incidents/inc-1' && (init?.method ?? 'GET') === 'GET') {
        return jsonResponse(current)
      }
      return jsonResponse({ error: { code: 'not_found', message: 'no route' } }, 404)
    })
    vi.stubGlobal('fetch', fetchMock)
    renderApp('/incidents?incident=inc-1', { me: { permissions: ['incident.read'] } })

    const control = await screen.findByRole('button', { name: new RegExp(`^${action}$`, 'i') })
    expect(control).toBeDisabled()
    expect(screen.getByText(/incident.write is required to resolve or reopen/i)).toBeInTheDocument()
    await userEvent.click(control)
    expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PATCH')).toBe(false)
  })

  test('lists what is open and matters, and says what it leaves out', async () => {
    const user = userEvent.setup()
    stubIncidents([
      incident,
      {
        ...incident,
        id: 'inc-2',
        title: 'Agent offline on agent:hq',
        target: 'agent:hq',
        status: 'resolved',
        resolution: 'alerts_over',
        started_at: '2026-01-01T00:00:00Z',
        resolved_at: '2026-01-01T00:20:00Z',
      },
      { ...incident, id: 'inc-3', title: 'Periodic beaconing', severity: 'info' },
      {
        ...incident,
        id: 'inc-4',
        title: 'Uplink over 500 Mbps',
        target: 'query:58c68040:e78c7edb',
        // It is over and waits whether it comes back.
        started_at: '2026-01-01T00:00:00Z',
        recovered_at: '2026-01-01T00:12:00Z',
      },
    ])
    renderApp('/incidents')
    const table = await screen.findByRole('table', {
      name: 'Incidents by severity and recent activity',
    })
    expect(within(table).getAllByRole('row')).toHaveLength(3)
    // A rule about traffic has no target that a reader would know.
    expect(within(table).getByRole('button', { name: 'Uplink over 500 Mbps' })).toBeInTheDocument()
    expect(within(table).queryByText(/query:/)).toBeNull()
    expect(within(table).getByText('well again after 12m 0s')).toBeInTheDocument()
    expect(screen.getByText(/Not shown: 1 that ended, 1 of severity info/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Show all' }))
    const all = await screen.findByRole('table', {
      name: 'Incidents by severity and recent activity',
    })
    expect(within(all).getAllByRole('row')).toHaveLength(5)
    expect(within(all).getByText('ended after 20m 0s')).toBeInTheDocument()
  })

  test('a link opens its incident although the list is narrowed to others', async () => {
    const over = { ...incident, status: 'resolved', resolution: 'quiet' }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = pathOf(input)
        if (path === '/v1/incidents')
          return jsonResponse({ items: [{ ...incident, id: 'inc-9', title: 'another' }, over] })
        if (path === '/v1/incidents/inc-1') return jsonResponse(over)
        return jsonResponse({ error: { code: 'not_found', message: 'no route' } }, 404)
      }),
    )
    renderApp('/incidents?incident=inc-1')
    expect(
      await screen.findByText(/It closed by itself, because nothing new came for a long time/),
    ).toBeInTheDocument()
  })

  test('an incident that is older than the list opens from its link', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = pathOf(input)
        if (path === '/v1/incidents')
          return jsonResponse({ items: [{ ...incident, id: 'inc-9', title: 'another' }] })
        if (path === '/v1/incidents/inc-1') return jsonResponse(incident)
        return jsonResponse({ error: { code: 'not_found', message: 'no route' } }, 404)
      }),
    )
    renderApp('/incidents?incident=inc-1&incident_severity=critical')
    expect(
      await screen.findByRole('heading', { name: /high loss to 192\.0\.2\.10/i }),
    ).toBeInTheDocument()
    // The way back keeps what the list was narrowed to.
    expect(screen.getByRole('link', { name: 'All incidents' })).toHaveAttribute(
      'href',
      '/incidents?incident_severity=critical',
    )
  })

  test('the newest incident that matters opens from the palette', async () => {
    stubIncidents([{ ...incident, id: 'inc-0', status: 'resolved', title: 'older' }, incident])
    renderApp('/incidents?task=incident-rca')
    expect(
      await screen.findByRole('heading', { name: /high loss to 192\.0\.2\.10/i }),
    ).toBeInTheDocument()
  })

  test('says that nothing is wrong when nothing is open', async () => {
    stubIncidents([{ ...incident, status: 'resolved' }])
    renderApp('/incidents')
    expect(await screen.findByText('Nothing is wrong right now')).toBeInTheDocument()
    expect(screen.queryByRole('table')).toBeNull()
  })

  test('the incidents page has no axe violations', async () => {
    stubIncidents()
    const { container } = renderApp('/incidents')
    const open = await screen.findByRole('button', { name: /high loss to 192\.0\.2\.10/i })
    expect(await axe(container)).toHaveNoViolations()
    await userEvent.click(open)
    await screen.findByRole('list', { name: /incident evidence on one time axis/i })
    expect(await axe(container)).toHaveNoViolations()
  })

  test('runs cited RCA inline and files an observe-only remediation proposal', async () => {
    const base = defaultFetch()
    const askCalls: Array<Record<string, unknown>> = []
    const proposalCalls: Array<Record<string, string>> = []
    let proposals: Proposal[] = []

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, string>) : {}

        if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
        if (path === '/v1/incidents/inc-1') return jsonResponse(incident)
        if (path === '/v1/ai/ask' && method === 'POST') {
          askCalls.push(body)
          return jsonResponse({
            id: 'ans_1',
            tenant: 't',
            question: body.question,
            root_cause: 'Most likely root cause: possible hijack of 192.0.2.0/24.',
            root_cause_citations: [{ evidence_id: 'E1' }],
            root_cause_grounded: true,
            confidence: 'high',
            model: 'builtin',
            reasoning: {
              adapter: 'builtin',
              execution: 'builtin_local',
              egress_consent: 'not_required',
            },
            insufficient_evidence: false,
            findings: [
              {
                statement: 'The BGP event is the strongest root-cause signal.',
                citations: [{ evidence_id: 'E1' }],
              },
            ],
            evidence: [
              {
                id: 'E1',
                domain: 'routing',
                plane: 'bgp',
                severity: 'critical',
                title: 'possible hijack of 192.0.2.0/24',
                summary: 'AS64500 originated a more-specific route.',
                ref: 'incident:inc-1',
                fields: { id: 'inc-1:1', target: '192.0.2.10' },
              },
            ],
          })
        }
        if (path === '/v1/remediation/proposals' && method === 'GET') {
          return jsonResponse({ items: proposals, approvals_enabled: false })
        }
        if (path === '/v1/remediation/proposals' && method === 'POST') {
          proposalCalls.push(body)
          const row: Proposal = {
            id: 'rem-incident',
            kind: body.kind,
            title: body.title,
            rationale: body.rationale,
            target: body.target,
            incident_id: body.incident_id,
            dry_run: { blast_radius: -1, note: 'review-only test proposal' },
            state: 'proposed',
            proposed_by: 'user:operator@probectl.test',
            created_at: '2026-01-01T00:02:00Z',
          }
          proposals = [row]
          return jsonResponse(row, 201)
        }
        return base(input, init)
      }),
    )

    renderApp('/incidents', {
      me: { permissions: ['incident.read', 'ai.query', 'remediation.propose'] },
    })
    await userEvent.click(
      await screen.findByRole('button', { name: /high loss to 192\.0\.2\.10/i }),
    )
    await userEvent.click(await screen.findByRole('button', { name: /explain this incident/i }))

    const inlineRCA = await screen.findByRole('region', {
      name: /explanation inspector/i,
    })
    expect(within(inlineRCA).getByText(/most likely root cause/i)).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: /ask \(ai\)/i })).not.toBeInTheDocument()
    expect(askCalls[0]).toMatchObject({
      question: 'What is behind "high loss to 192.0.2.10"?',
      subject: { surface: 'incident', incident_id: 'inc-1', target: '192.0.2.10' },
    })
    expect(JSON.stringify(askCalls[0])).not.toContain('tenant_id')

    await userEvent.click(screen.getByRole('button', { name: /propose remediation/i }))
    expect(proposalCalls).toHaveLength(1)
    expect(proposalCalls[0]).toMatchObject({
      kind: 'open_ticket',
      incident_id: 'inc-1',
      target: '192.0.2.10',
    })
    expect(JSON.stringify(proposalCalls[0])).not.toContain('tenant_id')
    expect(JSON.stringify(proposalCalls[0])).toMatch(/human review only/i)
    expect(JSON.stringify(proposalCalls[0])).toMatch(/must not execute/i)
    expect(JSON.stringify(proposalCalls[0])).toMatch(/E1/)

    await userEvent.click(screen.getByRole('link', { name: /admin & settings/i }))
    // Remediation proposals live under Admin > Operations & support.
    await userEvent.click(await screen.findByRole('link', { name: 'Operations & support' }))
    expect(await screen.findByText(/ai remediation proposals/i)).toBeInTheDocument()
    expect(screen.getByText(/review rca/i)).toBeInTheDocument()
    expect(screen.getByText(/advisory-only/i)).toBeInTheDocument()
  })
})
