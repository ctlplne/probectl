// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/**
 * The labels of an axis, without repeats. Ticks closer together than the format shows ("0.3 ms"
 * at 0.25 and at 0.3) would read the same, so only the one nearest to what it says keeps its label.
 */
export function distinctLabels(ticks: (number | null)[], format: (value: number) => string) {
  const labels = ticks.map((tick) => (tick == null ? '' : format(tick)))
  const off = (at: number) =>
    Math.abs((ticks[at] ?? 0) - Number.parseFloat(labels[at].replace(/[^\d.-]/g, '')))
  const kept = new Map<string, number>()
  labels.forEach((label, at) => {
    const held = kept.get(label)
    if (held === undefined || off(at) < off(held)) kept.set(label, at)
  })
  return labels.map((label, at) => (kept.get(label) === at ? label : ''))
}
