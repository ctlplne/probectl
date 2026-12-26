// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import { axe } from 'jest-axe'
import { judgeNow } from '../now/judge'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { ActiveAlert } from '../api/alerts'
import type { Incident } from '../api/incidents'
import type { Test } from '../api/tests'

const now = Date.parse('2026-12-27T08:00:00Z')
const works = (name: string, health: Partial<Test['health']> = {}): Test =>
  ({
    id: name.toLowerCase().replace(/ /g, '-'),
    name,
    type: 'http',
    target: 'https://shop.example',
    interval_seconds: 60,
    enabled: true,
    health: { state: 'passing', agents_reporting: 2, agents_failing: 0, recent: [], ...health },
  }) as unknown as Test
const incident = (id: string, more: Partial<Incident> = {}): Incident => ({
  id,
  tenant_id: 't',
  status: 'open',
  severity: 'critical',
  title: `Trouble ${id}`,
  started_at: '2026-12-27T07:40:00Z',
  last_seen_at: '2026-12-27T07:50:00Z',
  signal_count: 3,
  ...more,
})
const alert = (id: string, more: Partial<ActiveAlert> = {}): ActiveAlert =>
  ({
    fingerprint: id,
    rule_name: id,
    severity: 'warning',
    sentence: `${id} fires.`,
    since: '2026-12-27T07:45:00Z',
    labels: {},
    ...more,
  }) as ActiveAlert

describe('is all well?', () => {
  const judge = (
    tests?: Test[],
    incidents: Incident[] | undefined = [],
    alerts: ActiveAlert[] | undefined = [],
    judging = true,
  ) => judgeNow({ tests, incidents, alerts, judging, now })

  test('a line that answers and loses a fifth of the packets is not well', () => {
    const line = works('Office line', { state: 'degraded', problem: '20% of the packets are lost' })
    const verdict = judge([works('Shop'), line])
    expect(verdict.state).toBe('poor')
    expect(verdict.lines.map((one) => one.text)).toEqual([
      'Office line: 20% of the packets are lost',
    ])
    expect(verdict.working).toBe(1)
  })

  test('says what is wrong once, the worst first', () => {
    const verdict = judge(
      [
        works('Line', { state: 'degraded', problem: 'it is slow' }),
        works('Shop', { state: 'failing', problem: 'it answered with status 500' }),
        works('Silent', { state: 'no_data', last_run_at: '2026-12-27T06:00:00Z' }),
        works('New', { state: 'no_data', agents_reporting: 0 }),
        { ...works('Off', { state: 'failing' }), enabled: false },
      ],
      [
        incident('a', { taken: { user_id: 'u', by: 'Dana Reyes', at: '2026-12-27T07:42:00Z' } }),
        incident('b', { recovered_at: '2026-12-27T07:55:00Z' }),
        incident('c', { severity: 'info' }),
        incident('d', { status: 'resolved', resolved_at: '2026-12-26T09:00:00Z' }),
        incident('e', { status: 'resolved', resolved_at: '2026-12-25T09:00:00Z' }),
      ],
      [
        alert('of the shop', { labels: { test_id: 'shop' } }),
        alert('of the incident', { incident_id: 'a' }),
        alert('muted', { silenced_until: '2026-12-27T09:00:00Z' }),
        alert('An agent is offline'),
      ],
    )
    expect(verdict.state).toBe('trouble')
    expect(verdict.lines.map((one) => [one.tone, one.text, one.by])).toEqual([
      ['danger', 'Trouble a', 'Dana Reyes'],
      ['danger', 'Shop: it answered with status 500', undefined],
      ['warning', 'Line: it is slow', undefined],
      ['warning', 'Silent: no new results', undefined],
      ['warning', 'An agent is offline fires.', undefined],
    ])
    expect(verdict.ended).toBe(1)
  })

  test('is only well if somebody looks, and if something is measured', () => {
    expect(judge([works('Shop')]).state).toBe('well')
    expect(judge([works('Shop')], [], [], false).state).toBe('unknown')
    expect(judge(undefined).state).toBe('unknown')
    expect(judgeNow({ tests: [works('Shop')], alerts: [], judging: true, now }).state).toBe(
      'unknown',
    )
    expect(judge([]).state).toBe('empty')
    // What is known to be wrong is wrong, whatever else cannot be read.
    expect(judge(undefined, [incident('a')]).state).toBe('trouble')
  })
})

function serve(tests: Test[], incidents: Incident[] = [], alerts: ActiveAlert[] = []) {
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/tests') return jsonResponse({ items: tests })
    if (path === '/v1/incidents') return jsonResponse({ items: incidents })
    if (path === '/v1/alerts/active')
      return jsonResponse({ items: alerts, evaluator_running: true })
    if (path === '/v1/custom-dashboards/wall')
      return jsonResponse({
        id: 'wall',
        tenant_id: 't',
        owner_id: 'somebody',
        name: 'Hallway',
        shared: true,
        layout: {
          window: '1h',
          panels: [
            { id: 'a', kind: 'verdict', title: 'Is all well?', width: 'full' },
            { id: 'b', kind: 'test_state', title: 'Now' },
            {
              id: 'c',
              kind: 'test_grid',
              title: 'By agent',
              metric: 'availability',
              test_ids: ['office-line'],
            },
          ],
        },
        created_at: '2026-12-27T07:00:00Z',
        updated_at: '2026-12-27T07:00:00Z',
      })
    if (path === '/v1/grafana/api/v1/query_range')
      return jsonResponse({
        status: 'success',
        data: { result: [{ metric: { agent_id: 'agent-1' }, values: [[1, '1']] }] },
      })
    return base(input, init)
  })
}
const rights = ['test.read', 'incident.read', 'alert.read', 'agent.read', 'metrics.read']

test('the first page says how it is before it says how the setup went', async () => {
  serve(
    [works('Shop', { state: 'failing', problem: 'it answered with status 500' })],
    [incident('a', { taken: { user_id: 'u', by: 'Dana Reyes', at: '2026-12-27T07:42:00Z' } })],
  )
  const { container } = renderApp('/onboarding', { me: { permissions: rights } })
  expect(await screen.findByText('Something is wrong')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Trouble a' })).toHaveAttribute(
    'href',
    '/incidents?incident=a',
  )
  expect(screen.getByText('Dana Reyes is on it')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Shop: it answered with status 500' })).toHaveAttribute(
    'href',
    '/targets?test_id=shop',
  )
  expect(await axe(container)).toHaveNoViolations()
})

test('half of the truth is no verdict', async () => {
  serve([works('Shop')])
  renderApp('/onboarding', { me: { permissions: ['test.read', 'agent.read'] } })
  await screen.findByRole('region', { name: /progress|readiness/i }).catch(() => undefined)
  expect(screen.queryByText('All is well')).toBeNull()
})

test('a board in the hallway is not green while a line loses packets', async () => {
  serve([
    works('Shop'),
    works('Office line', { state: 'degraded', problem: '20% of the packets are lost' }),
  ])
  const { container } = renderApp('/dashboards/custom/wall', { me: { permissions: rights } })
  expect(await screen.findByText('Something is not as it should be')).toBeInTheDocument()
  const tiles = (await screen.findAllByRole('listitem')).filter((li) => li.dataset.state)
  expect(tiles.map((tile) => [tile.dataset.state, tile.textContent])).toEqual([
    ['degraded', 'Office linePoor20% of the packets are lost'],
    ['passing', 'ShopWorks'],
  ])
  // It is available all the time, and the row says why that is not all.
  const row = within(await screen.findByRole('table', { name: /By agent/ })).getAllByRole('row')[1]
  expect(row).toHaveTextContent('Office linePoor: 20% of the packets are lost')
  expect(row).toHaveTextContent('100%')
  expect(await axe(container)).toHaveNoViolations()
})
