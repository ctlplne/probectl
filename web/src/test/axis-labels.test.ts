// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test } from 'vitest'
import { distinctLabels } from '../lib/axisLabels'

const ms = (value: number) => `${value.toFixed(1)} ms`

test('an axis says each value once, beside the tick that is nearest to it', () => {
  expect(distinctLabels([0, 1, 2], ms)).toEqual(['0.0 ms', '1.0 ms', '2.0 ms'])
  expect(distinctLabels([0.2, 0.26, 0.3, 0.34, 0.4], ms)).toEqual([
    '0.2 ms',
    '',
    '0.3 ms',
    '',
    '0.4 ms',
  ])
  expect(distinctLabels([null, 100, null], ms)).toEqual(['', '100.0 ms', ''])
  // A format without a number still says it once.
  expect(distinctLabels([1, 2], () => 'many')).toEqual(['many', ''])
})
