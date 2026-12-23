// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/**
 * The readings that have no neighbor to draw a line to: the first ones of a new test, or one
 * between two gaps. Returns their places, or null when there are none.
 */
export function loneReadings(values: readonly (number | null | undefined)[]): number[] | null {
  const lone: number[] = []
  values.forEach((value, index) => {
    if (value != null && values[index - 1] == null && values[index + 1] == null) lone.push(index)
  })
  return lone.length > 0 ? lone : null
}
