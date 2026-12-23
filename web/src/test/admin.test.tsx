// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

const staleAgent = {
  id: 'agent-stale',
  name: 'edge-stale',
  hostname: 'edge-stale.example',
  agent_version: 'v1.3.0',
  status: 'online' as const,
  capabilities: ['flow'],
  last_seen_at: '2026-07-14T11:45:00Z',
  heartbeat_age_seconds: 900,
  heartbeat_state: 'stale' as const,
  heartbeat_reason: 'Last authenticated heartbeat is older than the 5m0s health gate.',
  version_state: 'supported_skew' as const,
  version_reason: 'Agent v1.3.0 is inside the supported N/N-1 window.',
  readiness_state: 'stale' as const,
  readiness_reason: 'Last authenticated heartbeat is older than the 5m0s health gate.',
  test_set: { applied_version: 3, current_version: 5, in_sync: false },
  l7_capture_posture: {
    enabled: true,
    consent_tenant: 'tenant-a',
    scope: ['exe:/usr/sbin/nginx', 'cgroup:/kubepods/pod-a'],
    redaction_mode: 'headers' as const,
    effective_mode: '' as const,
    redaction_floor: 'metadata' as const,
    active: false,
    state: 'refused_floor' as const,
    reported_at: '2026-07-14T11:40:00Z',
  },
  rollout_id: 'rollout-7',
  rollout_target: 'v1.4.0',
  rollout_cohort: 'canary' as const,
  rollout_state: 'applying' as const,
  rollout_halted: false,
  last_failure: 'Last authenticated heartbeat is older than the 5m0s health gate.',
  next_safe_action: {
    kind: 'verify_rollout_wave' as const,
    label: 'Review rollout health gate',
    reason: 'Confirm the signed target and fresh registry heartbeat before advancing.',
    href: '/docs/api#rollouts',
  },
}

const noHeartbeatAgent = {
  id: 'agent-never',
  name: 'new-collector',
  hostname: '',
  agent_version: '',
  status: 'registered' as const,
  capabilities: [] as string[],
  heartbeat_state: 'never_seen' as const,
  heartbeat_reason: 'Agent has not completed an authenticated heartbeat.',
  version_state: 'unknown' as const,
  version_reason: 'Agent has not reported a version.',
  readiness_state: 'never_connected' as const,
  readiness_reason: 'Agent has not completed an authenticated heartbeat.',
  rollout_halted: false,
  last_failure: 'Agent has not completed an authenticated heartbeat.',
  next_safe_action: {
    kind: 'inspect_heartbeat' as const,
    label: 'Inspect enrollment and heartbeat',
    reason: 'Review mTLS enrollment and transport evidence.',
    href: '/docs/api#rollouts',
  },
}

// DPR-176: an agent whose SVID has expired keeps looking like a transport
// problem — silent, stale, "inspect the heartbeat" — until an operator happens
// to read the agent's own logs. The fleet view has to name the credential.
const expiredIdentityAgent = {
  id: 'agent-expired-svid',
  name: 'browser-1',
  hostname: 'browser-1.example',
  agent_version: 'v1.4.0',
  status: 'offline' as const,
  capabilities: ['browser-rendered'],
  last_seen_at: '2026-07-14T03:00:00Z',
  heartbeat_age_seconds: 32400,
  heartbeat_state: 'stale' as const,
  heartbeat_reason: 'Agent is marked offline; inspect its last authenticated heartbeat.',
  version_state: 'current' as const,
  version_reason: 'Agent matches the control-plane version.',
  identity_expires_at: '2026-07-14T02:00:00Z',
  identity_state: 'expired' as const,
  identity_reason:
    'Agent identity expired 2026-07-14T02:00:00Z. An expired SVID cannot rotate itself; the agent must enroll again.',
  readiness_state: 'identity_expired' as const,
  readiness_reason:
    'Agent identity expired 2026-07-14T02:00:00Z. An expired SVID cannot rotate itself; the agent must enroll again.',
  rollout_halted: false,
  last_failure: 'Agent identity expired 2026-07-14T02:00:00Z.',
  next_safe_action: {
    kind: 'reenroll_identity' as const,
    label: 'Re-enroll this agent',
    reason: 'An expired SVID cannot rotate itself: mint a join token and enroll the agent again.',
    href: '/docs/api#rollouts',
  },
}

function fleetFetch(rolloutsAvailable: boolean) {
  const base = defaultFetch()
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) === '/v1/agents') {
      return jsonResponse({
        items: [staleAgent, noHeartbeatAgent, expiredIdentityAgent],
        control_version: 'v1.4.0',
        rollouts_available: rolloutsAvailable,
      })
    }
    return base(input, init)
  })
}

describe('Admin fleet health action center', () => {
  test('shows registry evidence and opens a read-only, human-gated safe action', async () => {
    const user = userEvent.setup()
    const fetchMock = fleetFetch(true)
    vi.stubGlobal('fetch', fetchMock)

    renderApp('/admin')

    const table = await screen.findByRole('table', { name: 'Registered agents' })
    expect(within(table).getByText('Stale heartbeat')).toBeInTheDocument()
    expect(within(table).getByText('No heartbeat')).toBeInTheDocument()
    expect(within(table).getByText('None reported')).toBeInTheDocument()
    expect(within(table).getByText('canary · applying')).toBeInTheDocument()
    expect(within(table).getAllByText(/older than the 5m0s health gate/)).toHaveLength(2)
    const outcomes = await screen.findByRole('list', {
      name: /per-target device collection outcome receipts/i,
    })
    expect(within(outcomes).getAllByText('edge-r1.internal')).toHaveLength(2)
    expect(within(outcomes).getByText('Failed')).toBeInTheDocument()
    expect(within(outcomes).getByText('Healthy, empty')).toBeInTheDocument()
    expect(
      within(outcomes).getByText('Verify local access to the configured target.'),
    ).toBeInTheDocument()
    expect(within(outcomes).queryByRole('table')).not.toBeInTheDocument()
    const flowQuality = await screen.findByRole('list', {
      name: /per-exporter flow ingest quality receipts/i,
    })
    expect(within(flowQuality).getByText('2001:db8:100:200::1234')).toBeInTheDocument()
    expect(
      within(flowQuality).getByText('Verify template export on this configured exporter.'),
    ).toBeInTheDocument()
    expect(
      within(flowQuality)
        .getByText('Continue monitoring; no change is recommended.')
        .closest('[data-action-tone]'),
    ).toHaveAttribute('data-action-tone', 'healthy')
    expect(
      within(flowQuality)
        .getByText('Verify template export on this configured exporter.')
        .closest('[data-action-tone]'),
    ).toHaveAttribute('data-action-tone', 'degraded')
    expect(within(flowQuality).queryByRole('table')).not.toBeInTheDocument()

    await user.click(within(table).getByRole('button', { name: 'Review rollout health gate' }))
    const dialog = await screen.findByRole('dialog', { name: 'Safe action for edge-stale' })
    expect(within(dialog).getByText(/probectl never updates an agent/i)).toBeInTheDocument()
    expect(within(dialog).getByText(/human-approved/i)).toBeInTheDocument()
    // D-43: the agent detail view shows the reported L7 capture posture.
    expect(
      within(dialog).getByText(
        'Refused: looser than the tenant floor · redaction headers (effective —, tenant floor metadata) · 2 scoped workloads',
      ),
    ).toBeInTheDocument()
    expect(
      within(dialog).getByRole('link', { name: /open rollout api and runbook/i }),
    ).toHaveAttribute('href', '/docs/api#rollouts')

    const mutation = fetchMock.mock.calls.find(([, init]) => (init?.method ?? 'GET') !== 'GET')
    expect(mutation, 'opening a safe action must not mutate fleet state').toBeUndefined()
  })

  test('reports rollout evidence unavailable without hiding fleet rows', async () => {
    vi.stubGlobal('fetch', fleetFetch(false))
    renderApp('/admin')

    expect(await screen.findByText(/staged-rollout evidence is unavailable/i)).toBeInTheDocument()
    expect(screen.getByText('edge-stale')).toBeInTheDocument()
    expect(screen.getAllByText('Rollout evidence unavailable').length).toBeGreaterThan(0)
  })
})

describe('Admin fleet identity lifetime', () => {
  // DPR-176: the agent kept working on the identity it held, then stopped for
  // good, and every column in this table said "heartbeat". The identity column
  // is what turns that into a sentence an operator can act on.
  test('names an expired agent identity and sends the operator to re-enrollment', async () => {
    vi.stubGlobal('fetch', fleetFetch(true))
    renderApp('/admin')

    const row = (await screen.findByText('browser-1')).closest('tr')
    if (!row) throw new Error('the fleet row for the expired-identity agent is missing')
    expect(within(row).getByText('Expired')).toBeInTheDocument()
    expect(within(row).getByText('Identity expired')).toBeInTheDocument()
    // The same sentence appears in the health column and in the identity column:
    // the cause is stated where the operator looks first and where they confirm.
    expect(within(row).getAllByText(/an expired svid cannot rotate itself/i).length).toBe(2)

    const action = within(row).getByRole('button', { name: /re-enroll this agent/i })
    await userEvent.click(action)
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/mint a join token/i)).toBeInTheDocument()
  })

  // G9: an operator can see whether each agent runs the tests the tenant defined.
  test('says whether each agent runs its tenant current central test set', async () => {
    vi.stubGlobal('fetch', fleetFetch(true))
    renderApp('/admin')

    const behind = (await screen.findByText('edge-stale')).closest('tr')
    if (!behind) throw new Error('the fleet row for the lagging agent is missing')
    expect(within(behind).getByText('Behind')).toBeInTheDocument()
    expect(within(behind).getByText('Running v3 of v5')).toBeInTheDocument()
    const off = (await screen.findByText('browser-1')).closest('tr')
    if (!off) throw new Error('the fleet row for the agent without a test set is missing')
    expect(within(off).getByText('Central tests off')).toBeInTheDocument()
  })

  test('a healthy agent shows its tests in sync', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/admin')

    const row = (await screen.findByText('agent-1')).closest('tr')
    if (!row) throw new Error('the fleet row for the healthy agent is missing')
    expect(within(row).getByText('In sync')).toBeInTheDocument()
    expect(within(row).getByText('Running v4 of v4')).toBeInTheDocument()
  })

  test('a healthy agent shows its identity as valid rather than saying nothing', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/admin')

    const row = (await screen.findByText('agent-1')).closest('tr')
    if (!row) throw new Error('the fleet row for the healthy agent is missing')
    expect(within(row).getByText('Valid')).toBeInTheDocument()
  })
})

test('viewer cannot open enrollment via buttons or a collector deep link', async () => {
  vi.stubGlobal('fetch', defaultFetch())
  renderApp('/admin?register_collector=flow', { me: { permissions: ['agent.read'] } })
  expect(await screen.findByRole('button', { name: 'Add a test agent' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Register collector' })).toBeDisabled()
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  expect(
    screen.getByText('Collector registration requires agent.write permission.'),
  ).toBeInTheDocument()
})
