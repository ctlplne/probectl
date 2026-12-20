// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { samplePath } from './pathFixture'

const agentID = '0961176d-13bf-4dc4-9be7-5468c4882b59'
const agent = `agent:${agentID}`
const troubled = '00000000-0000-4000-8000-0000000000d3'
const healthy = '00000000-0000-4000-8000-0000000000d1'

function resolution(ip: string, entity: string) {
  return {
    scope: { tenant_id: 't', context_id: 'ctx' },
    alias: { kind: 'address', value: ip },
    status: 'resolved',
    entity_id: entity,
    candidates: [],
    more_candidates: false,
  }
}

// The API adds health only when asked for it (include_health=true).
let withHealth = true

function health(extra: Record<string, unknown>) {
  if (!withHealth) return undefined
  return {
    status: 'observed_originals',
    from: '2026-06-04T11:00:00Z',
    to: '2026-06-04T12:00:00Z',
    method: 'original_counter_poll_start_mean',
    config_coverage: 'unavailable_no_context_bound_archive',
    counters: [],
    ...extra,
  }
}

function stubAPI(options: { names?: boolean } = {}) {
  const base = defaultFetch()
  const entityReads: string[] = []
  const nameReads: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'https://probectl.invalid')
      const p = pathOf(input)
      const vantage = url.searchParams.get('vantage') ?? 'control_plane'
      if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
        return jsonResponse({
          items: [
            {
              id: 't1',
              name: 'shop',
              type: 'icmp',
              target: '9.9.9.9',
              interval_seconds: 60,
              enabled: true,
            },
          ],
        })
      if (p === '/v1/tests/t1/path/vantages')
        return jsonResponse({
          items: [
            { vantage: 'control_plane', label: 'Control plane' },
            {
              vantage: agent,
              label: 'Agent edge-paris',
              agent_id: agentID,
              agent_name: 'edge-paris',
            },
          ],
        })
      if (p === '/v1/tests/t1/path') return jsonResponse({ ...samplePath, vantage })
      if (p === '/v1/tests/t1/path/history') return jsonResponse({ items: [] })
      if (p === '/v1/tests/t1/path/overlay')
        return jsonResponse({
          test_id: 't1',
          target: '9.9.9.9',
          truncated: false,
          items: [
            {
              vantage: 'control_plane',
              label: 'Control plane',
              round_id: 'r1',
              observed_at: '2026-06-04T12:00:00Z',
              path: samplePath,
            },
          ],
        })
      if (options.names && (p === `/v1/entities/${troubled}` || p === `/v1/entities/${healthy}`)) {
        nameReads.push(url.search)
        const id = p.slice('/v1/entities/'.length)
        return jsonResponse({
          scope: { tenant_id: 't', context_id: 'ctx' },
          id,
          kind: 'device',
          label: id === troubled ? 'core-rtr-2' : 'edge-rtr-1',
          created_at: '2026-05-01T09:00:00Z',
          updated_at: '2026-05-01T09:00:00Z',
        })
      }
      if (p === '/v1/tests/t1/path/entities') {
        entityReads.push(url.search)
        withHealth = url.searchParams.get('include_health') === 'true'
        return jsonResponse({
          test_id: 't1',
          context_id: 'ctx',
          status: 'current',
          items: [
            {
              ttl: 1,
              ip: '10.0.0.1',
              resolution: resolution('10.0.0.1', healthy),
              health: health({
                interface_id: 'if-uplink',
                counters: [
                  {
                    metric: 'probectl.device.if.in.octets',
                    rate_kind: 'exact_under_explicit_physical_bound',
                    rate_unit: 'bits/s',
                    utilization_numerator: '41',
                    utilization_denominator: '1',
                  },
                ],
              }),
            },
            {
              ttl: 2,
              ip: '10.0.0.3',
              resolution: resolution('10.0.0.3', troubled),
              health: health({
                interface_id: 'if-core-2',
                error_trends: [
                  {
                    metric: 'probectl.device.if.in.errors',
                    model: 'baseline',
                    observations: [],
                    rate_kind: 'minimum_under_counter_continuity',
                    sensitivity: 3,
                    baseline_samples: 12,
                    state: 'rising_minimum_rate',
                  },
                ],
              }),
            },
          ],
        })
      }
      return base(input, init)
    }),
  )
  return { entityReads, nameReads }
}

async function graph() {
  return screen.findByRole('group', { name: /network path to 9\.9\.9\.9 from 1 vantage\b/i })
}

describe('your devices on the path graph', () => {
  test('marks your interfaces, names their health and lists a problem where it breaks', async () => {
    const user = userEvent.setup()
    const api = stubAPI({ names: true })
    renderApp('/path', {
      me: { permissions: ['test.read', 'entities.read', 'metrics.read'] },
    })
    const shown = await graph()
    // Named as the tenant's registry names them, not by ID.
    const core = await within(shown).findByRole('button', {
      name: /hop 10\.0\.0\.3.*your device core-rtr-2: errors rising \(in errors\)/i,
    })
    expect(
      within(shown).getByRole('button', {
        name: /hop 10\.0\.0\.1.*your device edge-rtr-1: no rising errors/i,
      }),
    ).toBeInTheDocument()
    expect(api.nameReads.every((search) => search === '?context_id=ctx')).toBe(true)
    expect(core.querySelector('[data-owned-interface="problem"]')).not.toBeNull()

    const breaks = screen.getByRole('region', { name: 'Where it breaks' })
    expect(breaks).toHaveTextContent(
      'Your device core-rtr-2 at 10.0.0.3: errors rising (in errors).',
    )
    expect(breaks).not.toHaveTextContent('edge-rtr-1')
    const legend = screen.getByRole('list', { name: 'Legend' })
    expect(within(legend).getByText('Square: your device')).toBeInTheDocument()
    expect(
      within(legend).getByText('Amber ring: interface errors rising or at 90% or more'),
    ).toBeInTheDocument()

    await user.click(core)
    const details = screen.getByRole('region', { name: /selected hop/i })
    expect(within(details).getByText('if-core-2')).toBeInTheDocument()
    expect(within(details).getByText(troubled)).toBeInTheDocument()
    expect(within(details).getByText('Errors rising (in errors)')).toBeInTheDocument()
    expect(api.entityReads.every((search) => search.includes('include_health=true'))).toBe(true)
  })

  test("still marks them while the page reads an agent's rounds", async () => {
    stubAPI()
    renderApp(`/path?path_vantage=${encodeURIComponent(agent)}`, {
      me: { permissions: ['test.read', 'entities.read'] },
    })
    const shown = await graph()
    expect(
      await within(shown).findByRole('button', {
        name: new RegExp(
          `hop 10\\.0\\.0\\.3.*your device ${troubled}: interface health needs the metrics\\.read permission`,
          'i',
        ),
      }),
    ).toBeInTheDocument()
  })

  test('claims no device without the entities permission', async () => {
    const api = stubAPI()
    renderApp('/path', { me: { permissions: ['test.read', 'metrics.read'] } })
    const shown = await graph()
    await waitFor(() =>
      expect(within(shown).getByRole('button', { name: /hop 10\.0\.0\.3/i })).toBeInTheDocument(),
    )
    expect(within(shown).queryByRole('button', { name: /your device/i })).toBeNull()
    expect(
      within(screen.getByRole('list', { name: 'Legend' })).queryByText(/your device/i),
    ).toBeNull()
    expect(api.entityReads).toEqual([])
  })
})
