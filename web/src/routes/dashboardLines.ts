// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { WINDOW_STEP_SECONDS, type CustomDashboardWindow } from '../api/customDashboards'
import type { FlowCapacityPoint } from '../api/planes'
import { a as attribute, latencyOf, type LatestResult } from '../api/results'

/** As many lines as there are colors that can be told apart. */
export const MAX_LINES = 6

export interface Lines {
  timestamps: number[]
  series: { label: string; values: (number | null)[] }[]
  /** How many things were measured; more than there are lines when only the highest are drawn. */
  measured: number
}

interface Sample {
  id: string
  label: string
  at: number
  value: number
}

const mean = (values: number[]) => values.reduce((sum, v) => sum + v, 0) / values.length

/**
 * linesOf draws one line for each thing that was measured, through the average of its samples at
 * each time. A single line through all samples would jump from one thing to the next and show a
 * value that none of them has. With many things, those with the highest average are drawn.
 */
function linesOf(samples: Sample[]): Lines {
  const things = new Map<string, { label: string; at: Map<number, number[]> }>()
  for (const { id, label, at, value } of samples) {
    const thing = things.get(id) ?? { label, at: new Map<number, number[]>() }
    things.set(id, thing)
    thing.at.set(at, [...(thing.at.get(at) ?? []), value])
  }
  const timestamps = [...new Set(samples.map((sample) => sample.at))].sort((a, b) => a - b)
  const series = [...things.values()]
    .map(({ label, at }) => {
      const values = timestamps.map((time) => (at.has(time) ? mean(at.get(time)!) : null))
      return { label, values, height: mean(values.filter((v) => v !== null)) }
    })
    .sort((a, b) => b.height - a.height)
    .slice(0, MAX_LINES)
    .map(({ label, values }) => ({ label, values }))
  return { timestamps, series, measured: things.size }
}

/** One line for each test: the average of its agents in each step of the window. */
export function latencyLines(
  results: readonly LatestResult[],
  nameOf: (testID: string) => string | undefined,
  window: CustomDashboardWindow,
): Lines {
  const step = WINDOW_STEP_SECONDS[window] * 1000
  return linesOf(
    results.flatMap((result) => {
      const value = latencyOf(result)
      const at = Math.floor(Date.parse(result.observed_at) / step) * step
      if (value === undefined || Number.isNaN(at)) return []
      const id = attribute(result, 'probectl.test.id') ?? `${result.type} ${result.target ?? ''}`
      return [{ id, label: nameOf(id) ?? result.target ?? result.type, at, value }]
    }),
  )
}

/** One line for each interface of a router. The server has put its samples into steps already. */
export function capacityLines(
  points: readonly FlowCapacityPoint[],
  nameOf: (exporter: string) => string | undefined,
): Lines {
  return linesOf(
    points.flatMap(({ ts, exporter, iface, bps }) => {
      const at = Date.parse(ts)
      if (Number.isNaN(at)) return []
      const label = `${nameOf(exporter) ?? exporter} if${iface}`
      return [{ id: `${exporter} ${iface}`, label, at, value: bps }]
    }),
  )
}
