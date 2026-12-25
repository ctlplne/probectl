// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { PathOverlayItem } from '../api/paths'
import { comparePlaces } from '../viz/comparePlaces'

const place = (label: string, times: [string, number][], reached = true): PathOverlayItem =>
  ({
    vantage: `agent:${label}`,
    label: `Agent ${label}`,
    round_id: 'r',
    observed_at: '2026-12-25T14:00:00Z',
    path: {
      target: 'crm.example',
      destination_reached: reached,
      hops: times.map(([ip, ms], i) => ({
        ttl: i + 1,
        nodes: [{ ip, received: ms < 0 ? 0 : 3, rtt_min_ms: ms }],
      })),
    },
  }) as unknown as PathOverlayItem

// "Nothing stands out", said the page of the evaluation, while one office waited twice as long (DPR-1336).
describe('two places on the way to one target', () => {
  const a = place('probe-a', [
    ['10.21.0.1', 0.4],
    ['198.51.100.1', -1],
    ['198.51.100.9', 25.4],
    ['203.0.113.10', 38],
  ])
  const b = place('probe-b', [
    ['10.22.0.1', 0.5],
    ['203.0.113.10', 17],
  ])

  test('names the slower one, by how much, and the link that takes the most', () => {
    expect(comparePlaces([b, a])).toEqual({
      slow: 'probe-a',
      fast: 'probe-b',
      slowMs: 38,
      moreMs: 21,
      link: { from: '10.21.0.1', to: '198.51.100.9', ms: 25 },
    })
  })

  test('says nothing of one place, of a small difference or of a way that ends early', () => {
    expect(comparePlaces([a])).toBeUndefined()
    expect(comparePlaces([])).toBeUndefined()
    expect(comparePlaces([a, place('probe-c', [['203.0.113.10', 34]])])).toBeUndefined()
    expect(comparePlaces([a, place('probe-c', [['10.0.0.1', 1]], false)])).toBeUndefined()
  })
})
