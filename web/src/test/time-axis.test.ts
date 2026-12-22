// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import { axisTimes } from '../lib/timeAxis'

const at = (iso: string) => Date.parse(iso) / 1000

describe('the times under a chart', () => {
  test('are whole times in the page zone, with seconds only where they tell ticks apart', () => {
    const minutes = [at('2026-12-22T23:01:00Z'), null, at('2026-12-22T23:03:00Z')]
    expect(axisTimes(minutes, 'UTC', 'en')).toEqual(['23:01', '', '23:03'])
    expect(axisTimes(minutes, 'Asia/Kolkata', 'en')).toEqual(['04:31', '', '04:33'])
    expect(
      axisTimes([at('2026-12-22T23:01:00Z'), at('2026-12-22T23:01:30Z')], 'UTC', 'en'),
    ).toEqual(['23:01:00', '23:01:30'])
  })

  test('name the day where it changes, and only days when a tick is one', () => {
    expect(
      axisTimes(
        ['2026-12-22T18:00:00Z', '2026-12-23T00:00:00Z', '2026-12-23T06:00:00Z'].map(at),
        'UTC',
        'en',
      ),
    ).toEqual(['18:00', 'Dec 23', '06:00'])
    expect(
      axisTimes(['2026-12-22T00:00:00Z', '2026-12-23T00:00:00Z'].map(at), 'UTC', 'en'),
    ).toEqual(['Dec 22', 'Dec 23'])
    expect(axisTimes([], 'UTC', 'en')).toEqual([])
  })
})
