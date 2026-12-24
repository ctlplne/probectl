// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { LatestResult } from '../api/results'
import { capacityLines, latencyLines, MAX_LINES } from '../routes/dashboardLines'

const sample = (test: string, at: string, ms?: number, agent = 'hq'): LatestResult => ({
  agent_id: agent,
  type: 'http',
  target: `${test}.example`,
  success: ms !== undefined,
  duration_ms: ms,
  attributes: { 'probectl.test.id': test },
  observed_at: `2026-12-24T09:${at}Z`,
})

describe('the latency of several tests over time', () => {
  test('is one line for each test, not one line that jumps between them', () => {
    const lines = latencyLines(
      [
        sample('slow', '00:05', 80),
        sample('fast', '00:06', 2),
        sample('slow', '01:05', 90),
        sample('fast', '01:06', 4),
      ],
      (id) => (id === 'slow' ? 'Checkout' : undefined),
      '1h',
    )
    expect(lines.series).toEqual([
      { label: 'Checkout', values: [80, 90] },
      { label: 'fast.example', values: [2, 4] },
    ])
    expect(lines.timestamps).toEqual([
      Date.parse('2026-12-24T09:00:00Z'),
      Date.parse('2026-12-24T09:01:00Z'),
    ])
  })

  test('takes the average of the agents that ran it, and leaves a gap where none answered', () => {
    const lines = latencyLines(
      [
        sample('web', '00:05', 10, 'hq'),
        sample('web', '00:25', 30, 'branch'),
        sample('web', '01:05', undefined),
        sample('dns', '01:10', 5),
        sample('web', '02:05', 40),
      ],
      () => undefined,
      '1h',
    )
    expect(lines.series.map((s) => s.values)).toEqual([
      [20, null, 40],
      [null, 5, null],
    ])
  })

  test('draws the slowest when there are more tests than colors', () => {
    const many = Array.from({ length: 9 }, (_, i) => sample(`t${i}`, '00:05', i + 1))
    const lines = latencyLines(many, (id) => id, '1h')
    expect(lines.measured).toBe(9)
    expect(lines.series.map((s) => s.label)).toEqual(['t8', 't7', 't6', 't5', 't4', 't3'])
    expect(lines.series).toHaveLength(MAX_LINES)
  })
})

test('the traffic of two routers at the same time is two lines', () => {
  const point = (exporter: string, at: string, bps: number) => ({
    ts: `2026-12-24T09:${at}:00Z`,
    exporter,
    iface: 12,
    bps,
    pps: 1,
  })
  const lines = capacityLines(
    [
      point('198.18.0.3', '00', 1e6),
      point('198.18.0.2', '00', 5e6),
      point('198.18.0.3', '05', 2e6),
      point('198.18.0.2', '05', 6e6),
    ],
    (address) => (address === '198.18.0.2' ? 'sample-router-hq' : undefined),
  )
  expect(lines.timestamps).toHaveLength(2)
  expect(lines.series).toEqual([
    { label: 'sample-router-hq if12', values: [5e6, 6e6] },
    { label: '198.18.0.3 if12', values: [1e6, 2e6] },
  ])
})
