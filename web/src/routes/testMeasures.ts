// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { TestMeasure } from '../api/customDashboards'
import type { Test } from '../api/tests'
import { roundTripOf } from './testForm'

/** What a measurement is called, its unit, and its heading in a spreadsheet. */
export const MEASURES: Record<
  TestMeasure,
  { label: string; unit: string; column: string; range?: [number, number] }
> = {
  latency: { label: 'How long it took', unit: 'ms', column: 'took_ms' },
  availability: {
    label: 'How often it worked',
    unit: '%',
    column: 'worked_percent',
    range: [0, 100],
  },
  loss: { label: 'Packets lost', unit: '%', column: 'packets_lost_percent' },
  rtt: { label: 'Round trip', unit: 'ms', column: 'round_trip_ms' },
  connect: { label: 'Time to connect', unit: 'ms', column: 'connect_ms' },
  quality: {
    label: 'How a call would sound',
    unit: 'out of 5',
    column: 'call_quality_1_to_5',
    range: [1, 5],
  },
  jitter: { label: 'How unevenly packets came (jitter)', unit: 'ms', column: 'jitter_ms' },
}

/** What there is to see of a test, the most telling first. */
export function measuresOf(test: Test): TestMeasure[] {
  if (test.type === 'voice' || test.params?.measure === 'voice')
    return ['quality', 'jitter', 'rtt', 'loss', 'availability']
  const roundTrip = roundTripOf(test)
  return roundTrip ? [roundTrip, 'loss', 'availability'] : ['latency', 'availability']
}
