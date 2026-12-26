// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// What a test measured, gathered for somebody who has no account here.

import { fetchTestRange, type TestMeasure } from '../api/customDashboards'
import {
  controlPlaneVantage,
  fetchPathHistory,
  type PathOverlayItem,
  type PathSnapshot,
  type PathVantage,
} from '../api/paths'
import type { Test } from '../api/tests'
import { csvField } from '../viz/pathCsv'
import { isPrivateAddress, redactForSharing } from '../viz/pathRedact'
import type { ReportMeasure, Span } from '../viz/testReport'
import { MEASURES, measuresOf } from './testMeasures'

const MOST_VALUES = 10_000 // the metric store gives 11,000 values of a series at most
const MOST_WAYS = 4

/** The time between two values: that of the test, and more only where there would be too many. */
export function stepOf(test: Test, { from, to }: Span): number {
  return Math.max(test.interval_seconds ?? 60, Math.ceil((to - from) / 1000 / MOST_VALUES)) * 1000
}

/** How the ends of a test are called. Outside, the places that measured are numbered. */
export function endsOf(
  test: Test,
  agents: readonly string[],
  vantages: readonly PathVantage[],
  names: ReadonlyMap<string, string>,
  hidden: boolean,
) {
  const order = [...new Set([...vantages.map((v) => v.agent_id ?? ''), ...agents])].filter(Boolean)
  const place = (id: string, name?: string) =>
    hidden ? `Vantage ${order.indexOf(id) + 1}` : (name ?? names.get(id) ?? id)
  const targetHost = (test.target ?? '').replace(/^[a-z]+:\/\//i, '').replace(/[:/].*$/, '')
  const target =
    hidden && isPrivateAddress(targetHost) ? 'a private address' : test.target || 'the target'
  const from = (id: string) => place(id, vantages.find((v) => v.agent_id === id)?.agent_name)
  const to = (id: string) => {
    const way = vantages.find((v) => v.agent_id === id)
    if (!way?.peer_agent_id) return test.type === 'agent' ? 'the other end' : target
    return hidden && !order.includes(way.peer_agent_id)
      ? 'the other end'
      : place(way.peer_agent_id, way.peer_agent_name)
  }
  return { from, to, way: (id: string) => `${from(id)} → ${to(id)}` }
}

export type Ends = ReturnType<typeof endsOf>

export interface Measurements {
  step: number
  series: {
    key: TestMeasure
    lines: { agentID: string; points: { ts: number; value: number }[] }[]
  }[]
}

/** Every value that a test measured in a time. */
export async function measurementsOf(test: Test, span: Span): Promise<Measurements> {
  const step = stepOf(test, span)
  const range = {
    from: Math.floor(span.from / 1000),
    to: Math.floor(span.to / 1000),
    step: step / 1000,
  }
  const series = await Promise.all(
    measuresOf(test).map(async (key) => ({
      key,
      lines: (await fetchTestRange(test.id, key, range)).filter((line) => line.points.length > 0),
    })),
  )
  return { step, series: series.filter(({ lines }) => lines.length > 0) }
}

export const agentsIn = ({ series }: Measurements) => [
  ...new Set(series.flatMap(({ lines }) => lines.map((line) => line.agentID))),
]

export function reportMeasures({ series }: Measurements, ends: Ends): ReportMeasure[] {
  return series.map(({ key, lines }) => ({
    key,
    label: MEASURES[key].label,
    unit: MEASURES[key].unit,
    lines: lines.map(({ agentID, points }) => ({ who: ends.way(agentID), points })),
  }))
}

/** How bad a round was: not arrived is worst, then what was lost at the target, then how long it took. */
function badness({ path }: PathSnapshot) {
  const target = path.hops.flatMap((hop) => hop.nodes).find((node) => node.ip === path.target_ip)
  if (!path.destination_reached || !target) return Number.MAX_SAFE_INTEGER
  return (target.forwarding_loss_ratio ?? target.loss_ratio) * 1_000_000 + target.rtt_avg_ms
}

/** The way that the packets took: the worst round of each vantage while it was bad, and the last one
 * before that. */
export async function waysOf(
  test: Test,
  vantages: readonly PathVantage[],
  trouble: Span,
  ends: Ends,
  hidden: boolean,
): Promise<{ during: PathOverlayItem[]; before: PathOverlayItem[] }> {
  const iso = (ts: number) => new Date(ts).toISOString()
  const chosen = vantages
    .filter((v) => v.has_path !== false && (test.type !== 'agent' || v.agent_id))
    .slice(0, MOST_WAYS)
  const rounds = await Promise.all(
    chosen.map(async (vantage) => {
      const [bad, good] = await Promise.all([
        fetchPathHistory(
          test.id,
          { vantage: vantage.vantage, from: iso(trouble.from), to: iso(trouble.to) },
          100,
        ),
        fetchPathHistory(
          test.id,
          {
            vantage: vantage.vantage,
            from: iso(trouble.from - 86_400_000),
            to: iso(trouble.from - 1),
          },
          1,
        ),
      ])
      const worst = bad.reduce<PathSnapshot | undefined>(
        (most, round) => (most && badness(most) >= badness(round) ? most : round),
        undefined,
      )
      return { vantage, worst, good: good[0] }
    }),
  )
  const items = (pick: 'worst' | 'good') =>
    rounds.flatMap(({ vantage, ...of }) => {
      const round = of[pick]
      if (!round) return []
      return [
        {
          vantage: vantage.vantage,
          label: vantage.label,
          agent_id: vantage.agent_id,
          agent_name: vantage.agent_name,
          direction: vantage.direction,
          peer_agent_id: vantage.peer_agent_id,
          peer_agent_name: vantage.peer_agent_name,
          round_id: round.id,
          observed_at: round.observed_at,
          path: round.path,
        },
      ]
    })
  const [during, before] = [items('worst'), items('good')]
  if (!hidden) return { during, before }
  // One numbering of the private addresses for both, and the same numbers for the places as elsewhere.
  const all = [...during, ...before]
  const shared = redactForSharing(all).items.map((item, i): PathOverlayItem => {
    const id = all[i].agent_id
    if (!id)
      return { ...item, label: all[i].vantage === controlPlaneVantage ? 'The server' : item.label }
    const peer = all[i].peer_agent_id ? ends.to(id) : undefined
    return {
      ...item,
      vantage: ends.from(id),
      label: ends.from(id),
      ...(peer ? { peer_agent_name: peer, path: { ...item.path, target: peer } } : {}),
    }
  })
  return { during: shared.slice(0, during.length), before: shared.slice(during.length) }
}

/** A spreadsheet with a row for each moment and each agent. A byte order mark tells Excel that names may
 * have letters of any language. */
export function measurementsCSV({ series }: Measurements, ends: Ends): string {
  const rows = new Map<string, { ts: number; agentID: string; values: Map<TestMeasure, number> }>()
  for (const { key, lines } of series) {
    for (const { agentID, points } of lines) {
      for (const { ts, value } of points) {
        const at = `${ts}:${agentID}`
        const row = rows.get(at) ?? { ts, agentID, values: new Map<TestMeasure, number>() }
        row.values.set(key, value)
        rows.set(at, row)
      }
    }
  }
  const head = [
    'time_utc',
    'measured_by',
    'target',
    ...series.map(({ key }) => MEASURES[key].column),
  ]
  const body = [...rows.values()]
    .sort((a, b) => a.ts - b.ts || a.agentID.localeCompare(b.agentID))
    .map(({ ts, agentID, values }) => [
      new Date(ts).toISOString().slice(0, 19).replace('T', ' '),
      ends.from(agentID),
      ends.to(agentID),
      ...series.map(({ key }) => {
        const value = values.get(key)
        return value === undefined ? undefined : Number(value.toFixed(3))
      }),
    ])
  return `\uFEFF${[head, ...body].map((row) => row.map(csvField).join(',')).join('\r\n')}\r\n`
}
