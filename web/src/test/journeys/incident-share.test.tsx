// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '../renderApp'
import { APP_BASENAME } from '../../lib/links'
import { assertNoDoublePrefix, defaultFetch, jsonResponse, pathOf } from '../fetchStub'
import {
  JourneyRecorder,
  assertRequestsUseSessionTenant,
  type MeasuredRequest,
} from './measurement'

const tenantID = '00000000-0000-0000-0000-000000000001'
const incident = {
  id: 'inc-share',
  tenant_id: tenantID,
  status: 'open',
  severity: 'critical',
  title: 'checkout failures after route change',
  target: 'checkout.probectl.test',
  prefix: '192.0.2.0/24',
  started_at: '2026-07-14T12:00:00Z',
  last_seen_at: '2026-07-14T12:05:00Z',
  signal_count: 2,
  signals: [
    {
      plane: 'flow',
      kind: 'flow.path_shift',
      severity: 'warning',
      title: 'traffic shifted to transit-b',
      summary: 'Egress traffic moved away from the expected transit.',
      target: 'edge-r1',
      occurred_at: '2026-07-14T12:02:00Z',
    },
    {
      plane: 'bgp',
      kind: 'bgp.more_specific',
      severity: 'critical',
      title: 'unexpected more-specific route',
      summary: 'AS64550 announced a more-specific route immediately before impact.',
      prefix: '192.0.2.0/24',
      occurred_at: '2026-07-14T12:01:00Z',
    },
  ],
}

const answer = {
  id: 'answer-share',
  tenant: tenantID,
  question: 'What caused incident inc-share?',
  root_cause: 'The unexpected more-specific route likely shifted checkout traffic.',
  root_cause_citations: [{ evidence_id: 'E-bgp' }],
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
      statement: 'The route appeared before the observed path shift.',
      citations: [{ evidence_id: 'E-bgp' }],
    },
  ],
  evidence: [
    {
      id: 'E-bgp',
      domain: 'routing',
      plane: 'bgp',
      severity: 'critical',
      title: 'unexpected more-specific route',
      summary: 'AS64550 announced a more-specific route immediately before impact.',
      occurred_at: '2026-07-14T12:01:00Z',
      ref: 'incident:inc-share',
      fields: { id: 'inc-share:1', prefix: '192.0.2.0/24' },
    },
  ],
}

describe('J2 cited incident sharing', () => {
  test('copies and replays one stable tenant-safe snapshot in four clicks and no typing', async () => {
    const user = userEvent.setup()
    const requests: MeasuredRequest[] = []
    const clipboardWrite = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: clipboardWrite },
    })
    const base = defaultFetch()
    let artifact: Record<string, unknown> | undefined

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        assertNoDoublePrefix(input)
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        requests.push({
          url: String(input),
          method,
          headers: Object.fromEntries(new Headers(init?.headers).entries()),
          body: init?.body,
        })

        if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
        if (path === '/v1/incidents/inc-share') return jsonResponse(incident)
        if (path === '/v1/incidents/inc-share/changes') return jsonResponse({ items: [] })
        if (path === '/v1/remediation/proposals') {
          return jsonResponse({ items: [], approvals_enabled: false })
        }
        if (path === '/v1/ai/ask' && method === 'POST') return jsonResponse(answer)
        if (path === '/v1/incidents/inc-share/shares' && method === 'POST') {
          const request = JSON.parse(String(init?.body)) as {
            context: Record<string, unknown>
          }
          artifact = {
            id: 'share_0123456789abcdef',
            incident: { ...incident, tenant_id: '' },
            context: request.context,
            answer: { ...answer, tenant: '' },
            created_at: '2026-07-14T12:06:00Z',
            expires_at: '2026-07-21T12:06:00Z',
          }
          return jsonResponse(artifact, 201)
        }
        if (path === '/v1/incident-shares/share_0123456789abcdef' && method === 'GET') {
          return artifact ? jsonResponse(artifact) : jsonResponse({ error: 'not found' }, 404)
        }
        return base(input, init)
      }),
    )

    const first = renderApp('/incidents?incident_status=all&incident=inc-share', {
      me: { permissions: ['incident.read', 'ai.query'] },
    })
    const room = await screen.findByRole('region', {
      name: /unified five-plane incident room/i,
    })

    // Scoped: the clock timeline carries a marker with the same accessible
    // name; this step exercises the evidence ROW inside the flow plane region.
    const flowPlane = within(room).getByRole('region', { name: /flow analytics/i })
    await user.click(
      within(flowPlane).getByRole('button', { name: /traffic shifted to transit-b/i }),
    )
    await user.click(within(room).getByRole('button', { name: /explain this incident/i }))
    const explanation = await within(room).findByRole('region', {
      name: /explanation inspector/i,
    })
    await user.click(within(explanation).getAllByRole('link', { name: /^1: / })[0])
    await user.click(await within(room).findByRole('button', { name: /copy cited share link/i }))

    await waitFor(() => expect(clipboardWrite).toHaveBeenCalledTimes(1))
    const copied = String(clipboardWrite.mock.calls[0][0])
    const copiedURL = new URL(copied)
    // WEB-07: the copyable share link must carry the /ui router basename so it
    // resolves to a real served path instead of 404ing.
    expect(copiedURL.pathname).toBe(`${APP_BASENAME}/incidents`)
    expect(Array.from(copiedURL.searchParams.keys())).toEqual(['share'])
    expect(copied).not.toContain(tenantID)
    expect(copied).not.toMatch(/token|secret|password/i)

    const create = requests.find(
      (request) =>
        new URL(request.url, 'https://probectl.invalid').pathname ===
          '/v1/incidents/inc-share/shares' && request.method === 'POST',
    )
    expect(create).toBeDefined()
    const createBody = JSON.parse(String(create?.body)) as {
      context: {
        from: string
        to: string
        filters: Record<string, string>
        selection: { kind: string; id: string }
      }
    }
    expect(createBody.context).toEqual({
      from: new Date(incident.started_at).toISOString(),
      to: new Date(incident.last_seen_at).toISOString(),
      filters: { incident_status: 'all' },
      selection: { kind: 'evidence', id: 'inc-share:1' },
    })
    expect(JSON.stringify(createBody)).not.toContain(tenantID)

    first.unmount()
    const replayRequestStart = requests.length
    // A real <BrowserRouter basename="/ui"> strips the basename before route
    // matching; renderApp's MemoryRouter mounts routes at the root, so strip the
    // basename exactly as the app's router would before replaying the link.
    const replayPath = copiedURL.pathname.slice(APP_BASENAME.length)
    renderApp(`${replayPath}${copiedURL.search}`)
    const replay = await screen.findByRole('region', {
      name: /unified five-plane incident room/i,
    })
    expect(within(replay).getByText(/fixed, tenant-authorized snapshot/i)).toBeInTheDocument()
    expect(within(replay).getByText('incident_status=all')).toBeInTheDocument()
    expect(within(replay).getByText('inc-share:1')).toBeInTheDocument()
    expect(within(replay).getByText(/more-specific route likely shifted/i)).toBeInTheDocument()
    expect(within(replay).getByText(/built-in.*local\/air-gapped/i)).toBeInTheDocument()
    expect(within(replay).getAllByRole('link', { name: /^1: / }).length).toBeGreaterThan(0)
    // Scoped to the plane region — the clock marker shares this accessible
    // name and, by design, the same pressed selection state.
    const replayBgpPlane = within(replay).getByRole('region', { name: /bgp & routing/i })
    expect(
      within(replayBgpPlane).getByRole('button', { name: /unexpected more-specific route/i }),
    ).toHaveAttribute('aria-pressed', 'true')
    expect(within(replay).queryByRole('button', { name: /resolve/i })).not.toBeInTheDocument()
    const replayPaths = requests
      .slice(replayRequestStart)
      .map((request) => new URL(request.url, 'https://probectl.invalid').pathname)
    expect(replayPaths).toContain('/v1/incident-shares/share_0123456789abcdef')
    expect(replayPaths).not.toContain('/v1/incidents')
    expect(replayPaths).not.toContain('/v1/incidents/inc-share')
    expect(replayPaths).not.toContain('/v1/incidents/inc-share/changes')
    expect(replayPaths).not.toContain('/v1/remediation/proposals')

    assertRequestsUseSessionTenant(requests)
    const measurement = new JourneyRecorder('J2', 'incident to cited RCA to share')
      .pointer(4)
      .activeTimeProxy({
        min_ms: 15_000,
        max_ms: 45_000,
        basis: 'select evidence, run inline RCA, follow its citation, and copy one stable link',
      })
      .complete(
        'four pointer interactions and zero typed characters',
        'copied URL contains only a random share artifact ID',
        'authenticated replay restores absolute time, filters, selection, citations, and reasoning provenance',
      )
      .snapshot()

    expect(measurement.pointer_interactions).toBeLessThanOrEqual(5)
    expect(measurement.typed_characters).toBe(0)
    expect(measurement.context_breaks).toBe(0)
    expect(measurement.outcome.status).toBe('complete')
  })

  // WEB-13: opening a ?task=incident-share deep link must NOT mint a share on
  // load — a share is a persisting POST (fresh server-side RCA). The incident
  // room renders (incident + shared answer), but no POST is issued until a click.
  test('a ?task=incident-share deep link issues no share-creating POST on load', async () => {
    const shareId = 'share_0123456789abcdef'
    const artifact = {
      id: shareId,
      incident: { ...incident, tenant_id: '' },
      context: {
        from: incident.started_at,
        to: incident.last_seen_at,
        filters: { incident_status: 'all' },
        selection: { kind: 'evidence', id: 'inc-share:1' },
      },
      answer: { ...answer, tenant: '' },
      created_at: '2026-07-14T12:06:00Z',
      expires_at: '2026-07-21T12:06:00Z',
    }
    const requests: { method: string; path: string }[] = []
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        assertNoDoublePrefix(input)
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        requests.push({ method, path })
        if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
        if (path === '/v1/incidents/inc-share') return jsonResponse(incident)
        if (path === '/v1/incidents/inc-share/changes') return jsonResponse({ items: [] })
        if (path === '/v1/remediation/proposals')
          return jsonResponse({ items: [], approvals_enabled: false })
        if (path === `/v1/incident-shares/${shareId}` && method === 'GET')
          return jsonResponse(artifact)
        return base(input, init)
      }),
    )

    renderApp(`/incidents?share=${shareId}&task=incident-share`)
    await screen.findByRole('region', { name: /unified five-plane incident room/i })

    // The deep link opened the room but minted nothing: no POST, none to /shares.
    expect(requests.some((r) => r.method === 'POST')).toBe(false)
    expect(requests.some((r) => r.path.endsWith('/shares'))).toBe(false)
  })

  test('an incident writer revokes the current shared snapshot with a tenant-free request', async () => {
    const user = userEvent.setup()
    const shareId = 'share_0123456789abcdef'
    const artifact = {
      id: shareId,
      incident: { ...incident, tenant_id: '' },
      context: { from: incident.started_at, to: incident.last_seen_at, filters: {} },
      answer: { ...answer, tenant: '' },
      created_at: '2026-07-14T12:06:00Z',
      expires_at: '2026-07-21T12:06:00Z',
    }
    const requests: { method: string; path: string }[] = []
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        assertNoDoublePrefix(input)
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        requests.push({ method, path })
        if (path === `/v1/incident-shares/${shareId}` && method === 'GET')
          return jsonResponse(artifact)
        if (path === `/v1/incident-shares/${shareId}` && method === 'DELETE')
          return new Response(null, { status: 204 })
        if (path === '/v1/incidents') return jsonResponse({ items: [incident] })
        if (path === '/v1/incidents/inc-share') return jsonResponse(incident)
        if (path === '/v1/incidents/inc-share/changes') return jsonResponse({ items: [] })
        return base(input, init)
      }),
    )

    renderApp(`/incidents?share=${shareId}`, {
      me: { permissions: ['incident.read', 'incident.write', 'ai.query'] },
    })
    await user.click(await screen.findByRole('button', { name: /revoke share/i }))
    await waitFor(() =>
      expect(requests).toContainEqual({
        method: 'DELETE',
        path: `/v1/incident-shares/${shareId}`,
      }),
    )
    expect(requests.some((r) => r.path.includes(tenantID))).toBe(false)
    expect(await screen.findByText('Incident share revoked')).toBeInTheDocument()
  })
})
