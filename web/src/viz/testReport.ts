// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// What a test measured, put into figures and sentences that somebody can read who does not know
// probectl: how it was while the line was bad, and how it was before.

import type { TestMeasure } from '../api/customDashboards'

export interface Point {
  ts: number
  value: number
}

/** What one agent measured on its way to the target. */
export interface ReportLine {
  who: string
  points: Point[]
}

export interface ReportMeasure {
  key: TestMeasure
  label: string
  unit: string
  lines: ReportLine[]
}

export interface Span {
  from: number
  to: number
}

const MINUTE = 60_000
const HOUR = 60 * MINUTE

/** The longest time that a report or a spreadsheet covers. */
export const LONGEST = 7 * 24 * HOUR

/** A report shows as much before and after the trouble as the trouble lasted, because only the
 * comparison proves something: half an hour at least, and a day at most. */
export function shownAround(trouble: Span, now: number): Span {
  const around = Math.min(Math.max(trouble.to - trouble.from, 30 * MINUTE), 24 * HOUR)
  return { from: trouble.from - around, to: Math.min(trouble.to + around, now) }
}

export interface Figures {
  typical: number
  worst: number
  mean: number
}

const median = (sorted: number[]) => sorted[Math.floor((sorted.length - 1) / 2)]

/** The figures of one line in a time, or nothing if nothing was measured then. */
export function figuresOf(
  { points }: ReportLine,
  key: TestMeasure,
  { from, to }: Span,
): Figures | undefined {
  const values = points
    .filter((p) => p.ts >= from && p.ts < to)
    .map((p) => p.value)
    .sort((a, b) => a - b)
  if (values.length === 0) return undefined
  const lowIsBad = key === 'availability' || key === 'quality'
  return {
    typical: median(values),
    worst: lowIsBad ? values[0] : values[values.length - 1],
    mean: values.reduce((sum, value) => sum + value, 0) / values.length,
  }
}

const DELAYS: readonly TestMeasure[] = ['rtt', 'connect', 'latency']

/** Whether a value is far from what is usual on this line. */
function isBad(key: TestMeasure, value: number, usual: number) {
  if (key === 'availability') return value < 100
  if (key === 'loss') return value >= Math.max(5, usual + 5)
  if (DELAYS.includes(key)) return value > usual * 1.5 + 10
  return false
}

/** When it was bad last. Shorter breaks between bad moments belong to it, a single one does not make
 * a trouble. */
export function lastTrouble(measures: readonly ReportMeasure[], step: number): Span | undefined {
  const bad = new Set<number>()
  for (const { key, lines } of measures) {
    for (const { points } of lines) {
      if (points.length === 0) continue
      const usual = median(points.map((p) => p.value).sort((a, b) => a - b))
      for (const p of points) if (isBad(key, p.value, usual)) bad.add(p.ts)
    }
  }
  const moments = [...bad].sort((a, b) => a - b)
  const pause = Math.max(10 * MINUTE, 3 * step)
  let to = moments.length - 1
  while (to >= 0) {
    let from = to
    while (from > 0 && moments[from] - moments[from - 1] <= pause) from -= 1
    if (from < to) return { from: moments[from], to: moments[to] + step }
    to = from - 1
  }
  return undefined
}

/** How long a time is, in whole minutes: "1 hour 20 minutes". */
export function lengthOf({ from, to }: Span): string {
  const minutes = Math.max(1, Math.round((to - from) / MINUTE))
  const parts: [number, string][] = [
    [Math.floor(minutes / 1440), 'day'],
    [Math.floor((minutes % 1440) / 60), 'hour'],
    [minutes % 60, 'minute'],
  ]
  return parts
    .filter(([n]) => n > 0)
    .map(([n, unit]) => `${n} ${unit}${n === 1 ? '' : 's'}`)
    .join(' ')
}

export type Say = (value: number, unit: string) => string

/** What a line went through, in sentences: nobody has to read it out of a curve. */
export function sayLine(
  who: string,
  measures: readonly ReportMeasure[],
  trouble: Span,
  before: Span,
  say: Say,
): string {
  const said: string[] = []
  for (const { key, unit, lines } of measures) {
    const line = lines.find((one) => one.who === who)
    const during = line && figuresOf(line, key, trouble)
    if (!line || !during) continue
    const usual = figuresOf(line, key, before)
    if (key === 'loss' && during.mean >= 0.5) {
      const once = !usual
        ? ''
        : usual.mean < 0.05
          ? ' Before that, no packet was lost.'
          : ` Before that, ${say(usual.mean, unit)} were lost.`
      said.push(
        `${say(during.mean, unit)} of the packets were lost on average, and ${say(during.worst, unit)} at worst.${once}`,
      )
    } else if (DELAYS.includes(key) && (!usual || during.mean > usual.typical * 1.2 + 2)) {
      const what =
        key === 'latency' ? 'It took' : key === 'rtt' ? 'A round trip took' : 'Connecting took'
      said.push(
        `${what} ${say(during.mean, unit)} on average, and ${say(during.worst, unit)} at worst.${
          usual ? ` Before that, ${say(usual.typical, unit)} were usual.` : ''
        }`,
      )
    } else if (key === 'availability' && during.mean < 100) {
      said.push(`${say(100 - during.mean, unit)} of the tests failed altogether.`)
    }
  }
  return said.join(' ')
}

/** The marks of a time axis: whole minutes, hours or days, eight at most. */
export function timeMarks({ from, to }: Span): number[] {
  const steps = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440].map((m) => m * MINUTE)
  const step = steps.find((s) => (to - from) / s <= 8) ?? 1440 * MINUTE
  const marks: number[] = []
  for (let at = Math.ceil(from / step) * step; at <= to; at += step) marks.push(at)
  return marks
}

/** The marks of a value axis from zero: round numbers, the last one above everything. */
export function valueMarks(most: number): number[] {
  if (most <= 0) return [0, 1]
  const rough = most / 4
  const size = 10 ** Math.floor(Math.log10(rough))
  const step = [1, 2, 2.5, 5, 10].map((n) => n * size).find((s) => s >= rough) ?? rough
  const marks = [0]
  while (marks[marks.length - 1] < most) marks.push(Number((marks.length * step).toPrecision(12)))
  return marks
}

/** The runs of a curve: it ends where nothing was measured, and does not jump over it. Long curves keep
 * the worst value of each stretch, so that a short failure stays visible. */
export function runsOf(
  points: readonly Point[],
  step: number,
  key: TestMeasure,
  most = 600,
): Point[][] {
  const size = Math.ceil(points.length / most)
  const lowIsBad = key === 'availability' || key === 'quality'
  const kept: Point[] = []
  for (let i = 0; i < points.length; i += size) {
    kept.push(
      points
        .slice(i, i + size)
        .reduce((worst, p) =>
          (lowIsBad ? p.value < worst.value : p.value > worst.value) ? p : worst,
        ),
    )
  }
  const runs: Point[][] = []
  for (const p of kept) {
    const run = runs[runs.length - 1]
    if (run && p.ts - run[run.length - 1].ts <= 3 * step * size) run.push(p)
    else runs.push([p])
  }
  return runs
}
