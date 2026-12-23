// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { FlowFilter, FlowFilterField, FlowGroupBy, FlowTopResponse } from '../api/planes'

/** How far back traffic is shown, and how finely it is drawn. */
export const FLOW_RANGES = {
  '15m': { seconds: 900, bucket: '1m', bucketSeconds: 60 },
  '1h': { seconds: 3_600, bucket: '3m', bucketSeconds: 180 },
  '6h': { seconds: 21_600, bucket: '15m', bucketSeconds: 900 },
  '24h': { seconds: 86_400, bucket: '1h', bucketSeconds: 3_600 },
  '168h': { seconds: 604_800, bucket: '6h', bucketSeconds: 21_600 },
} as const
/** One line can be drawn more finely than six, and a short peak then stays a peak. */
export const FLOW_FINELY: Record<FlowRange, { bucket: string; bucketSeconds: number }> = {
  '15m': { bucket: '1m', bucketSeconds: 60 },
  '1h': { bucket: '1m', bucketSeconds: 60 },
  '6h': { bucket: '5m', bucketSeconds: 300 },
  '24h': { bucket: '15m', bucketSeconds: 900 },
  '168h': { bucket: '2h', bucketSeconds: 7_200 },
}
export type FlowRange = keyof typeof FLOW_RANGES
export const FLOW_RANGE_KEYS = Object.keys(FLOW_RANGES) as FlowRange[]

export const FLOW_GROUPS: FlowGroupBy[] = [
  'site',
  'exporter',
  'src',
  'dst',
  'pair',
  'port',
  'as_name',
  'src_asn',
  'dst_asn',
  'src_country',
  'dst_country',
  'protocol',
]

/** What the page shows. It lives in the address, and a saved view is exactly this. */
export interface FlowView {
  by: FlowGroupBy
  range: FlowRange
  filters: FlowFilter[]
  /** The limit of the rule that this traffic is about, in bits a second. */
  limit?: number
}

const FIELDS: ReadonlySet<string> = new Set<FlowFilterField>([
  ...FLOW_GROUPS.filter((group): group is Exclude<FlowGroupBy, 'pair'> => group !== 'pair'),
  'group_as_name',
  'group_port',
])

export function flowViewFrom(read: (key: string) => string | null | undefined): FlowView {
  const by = read('flow_by') as FlowGroupBy
  const range = read('flow_range') as FlowRange
  const limit = Number(read('flow_limit'))
  return {
    by: FLOW_GROUPS.includes(by) ? by : 'src',
    range: FLOW_RANGE_KEYS.includes(range) ? range : '1h',
    filters: (read('flow_filters') ?? '')
      .split('|')
      .map((one) => {
        const [field, value] = one.split(':')
        return { field: field as FlowFilterField, value: decodeSafely(value ?? '') }
      })
      .filter((one) => FIELDS.has(one.field) && one.value !== ''),
    ...(limit > 0 ? { limit } : {}),
  }
}

/** Only what differs from the first view, so a plain address stays plain. */
export function flowViewParams({ by, range, filters, limit }: FlowView): Record<string, string> {
  return {
    ...(by === 'src' ? {} : { flow_by: by }),
    ...(range === '1h' ? {} : { flow_range: range }),
    ...(filters.length === 0
      ? {}
      : {
          flow_filters: filters
            .map((one) => `${one.field}:${encodeURIComponent(one.value)}`)
            .join('|'),
        }),
    ...(limit ? { flow_limit: String(Math.round(limit)) } : {}),
  }
}

/** The traffic page on the traffic that a rule adds up: its query is a saved view, and the rule
 * says how much is too much. */
export const trafficOfView = (viewID: string, range: FlowRange = '1h', ruleID = '') =>
  `/planes/flow?${new URLSearchParams({
    traffic_of: viewID,
    flow_range: range,
    ...(ruleID ? { rule: ruleID } : {}),
  })}`

function decodeSafely(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return ''
  }
}

/**
 * The lines of the chart, in bits per second. The first and the last slice of a
 * range are cut off by it, and would look like traffic that rises and falls, so
 * they are left out as long as something else is there. A slice in between in which
 * nothing was recorded is a gap in the line, not a straight line across it.
 */
export function flowRateSeries(
  answer: FlowTopResponse,
  range: FlowRange,
  asOf: number,
  bucketSeconds: number = FLOW_RANGES[range].bucketSeconds,
) {
  const { seconds } = FLOW_RANGES[range]
  const points = answer.series ?? []
  const all = withoutHoles([...new Set(points.map((point) => point.ts))].sort(), bucketSeconds)
  const whole = all.filter((ts) => {
    const from = Date.parse(ts)
    return from >= asOf - seconds * 1000 && from + bucketSeconds * 1000 <= asOf
  })
  const timestamps = whole.length > 0 ? whole : all
  const rows = answer.items.slice(0, answer.series_limit ?? 6)
  return {
    timestamps,
    series: rows.map((row) => {
      const values = new Map(
        points
          .filter((point) => point.key === row.key && (point.detail ?? '') === (row.detail ?? ''))
          .map((point) => [point.ts, (point.bytes * 8) / bucketSeconds]),
      )
      return { row, values: timestamps.map((ts) => values.get(ts) ?? null) }
    }),
  }
}

/** The grouping with the fewest groups that together are all the traffic of the filters. */
export function wholeBy(filters: FlowFilter[]): FlowGroupBy {
  const field = filters.length === 1 ? filters[0].field : undefined
  return field === 'exporter' || field === 'site' ? field : 'protocol'
}

/** All of it as one line, in the slices of FLOW_FINELY. */
export function totalRate(answer: FlowTopResponse, range: FlowRange, asOf: number) {
  const fine = FLOW_FINELY[range].bucketSeconds
  const { timestamps, series } = flowRateSeries(answer, range, asOf, fine)
  return {
    timestamps,
    values: timestamps.map((_, at) => {
      const there = series.map(({ values }) => values[at]).filter((value) => value !== null)
      return there.length > 0 ? there.reduce((sum, value) => sum + value, 0) : null
    }),
  }
}

/** Adds the slices between the first and the last that nobody recorded anything in. */
function withoutHoles(known: string[], bucketSeconds: number): string[] {
  const at = new Map(known.map((ts) => [Date.parse(ts), ts]))
  const first = Date.parse(known[0] ?? '')
  const last = Date.parse(known[known.length - 1] ?? '')
  if (!Number.isFinite(first) || !Number.isFinite(last)) return known
  for (let time = first; time < last; time += bucketSeconds * 1000)
    if (!at.has(time)) at.set(time, new Date(time).toISOString())
  return [...at.entries()].sort(([a], [b]) => a - b).map(([, ts]) => ts)
}
