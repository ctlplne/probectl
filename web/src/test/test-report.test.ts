// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import {
  figuresOf,
  lastTrouble,
  lengthOf,
  runsOf,
  sayLine,
  shownAround,
  timeMarks,
  valueMarks,
  type ReportMeasure,
} from '../viz/testReport'

const MIN = 60_000
const start = Date.parse('2026-12-26T14:00:00Z')

/** A line that is measured once a minute for three hours, and is bad from 15:05 to 15:45. */
function line(good: number, bad: number, who = 'Office A → Office B') {
  return {
    who,
    points: Array.from({ length: 180 }, (_, i) => ({
      ts: start + i * MIN,
      value: i >= 65 && i < 105 ? bad : good,
    })),
  }
}

const measures: ReportMeasure[] = [
  { key: 'rtt', label: 'Round trip', unit: 'ms', lines: [line(10, 130)] },
  { key: 'loss', label: 'Packets lost', unit: '%', lines: [line(0, 21)] },
  { key: 'availability', label: 'How often it worked', unit: '%', lines: [line(100, 100)] },
]
const trouble = { from: start + 65 * MIN, to: start + 105 * MIN }
const say = (value: number, unit: string) =>
  `${Math.round(value)}${unit === '%' ? '%' : ` ${unit}`}`

describe('what a test measured, for somebody outside', () => {
  test('finds when it was bad last', () => {
    expect(lastTrouble(measures, MIN)).toEqual(trouble)
    const calm = [{ ...measures[0], lines: [line(10, 10)] }]
    expect(lastTrouble(calm, MIN)).toBeUndefined()
  })

  test('one bad moment is no trouble, and a short break does not end one', () => {
    const points = line(0, 0).points.map((p, i) => ({
      ...p,
      value: i === 150 || (i >= 20 && i < 24) || (i >= 30 && i < 33) ? 40 : 0,
    }))
    const found = lastTrouble([{ ...measures[1], lines: [{ who: 'a', points }] }], MIN)
    expect(found).toEqual({ from: start + 20 * MIN, to: start + 33 * MIN })
  })

  test('shows as much before and after as the trouble lasted, and nothing that is still to come', () => {
    expect(shownAround(trouble, start + 24 * 60 * MIN)).toEqual({
      from: trouble.from - 40 * MIN,
      to: trouble.to + 40 * MIN,
    })
    expect(shownAround(trouble, trouble.to).to).toBe(trouble.to)
    // Five bad minutes are compared with half an hour.
    expect(shownAround({ from: start, to: start + 5 * MIN }, start + 60 * MIN)).toEqual({
      from: start - 30 * MIN,
      to: start + 35 * MIN,
    })
  })

  test('says in sentences what the line went through, and what was usual', () => {
    const before = { from: trouble.from - 40 * MIN, to: trouble.from }
    expect(sayLine('Office A → Office B', measures, trouble, before, say)).toBe(
      'A round trip took 130 ms on average, and 130 ms at worst. Before that, 10 ms were usual. ' +
        '21% of the packets were lost on average, and 21% at worst. Before that, no packet was lost.',
    )
    expect(sayLine('Office A → Office B', measures, before, before, say)).toBe('')
  })

  test('the figures of a time without a measurement are missing, not zero', () => {
    expect(
      figuresOf(measures[0].lines[0], 'rtt', { from: start - 60 * MIN, to: start }),
    ).toBeUndefined()
    expect(figuresOf(line(100, 0), 'availability', trouble)).toEqual({
      typical: 0,
      worst: 0,
      mean: 0,
    })
  })

  test('says how long a time was the way one says it', () => {
    const span = (minutes: number) => lengthOf({ from: start, to: start + minutes * MIN })
    expect([1, 40, 80, 60 * 24 + 61].map(span)).toEqual([
      '1 minute',
      '40 minutes',
      '1 hour 20 minutes',
      '1 day 1 hour 1 minute',
    ])
  })

  test('marks the axes with round numbers', () => {
    expect(valueMarks(240)).toEqual([0, 100, 200, 300])
    expect(valueMarks(0)).toEqual([0, 1])
    expect(valueMarks(0.7)).toEqual([0, 0.2, 0.4, 0.6, 0.8])
    const marks = timeMarks({ from: start, to: start + 180 * MIN })
    expect(marks.length).toBeLessThanOrEqual(9)
    expect(marks.every((at) => at % (30 * MIN) === 0)).toBe(true)
  })

  test('a curve ends where nothing was measured, and a long one keeps its worst moment', () => {
    const { points } = line(10, 130)
    const withGap = points.filter((_, i) => i < 30 || i > 60)
    expect(runsOf(withGap, MIN, 'rtt').map((run) => run.length)).toEqual([30, 119])
    const spike = points.map((p, i) => ({ ...p, value: i === 91 ? 999 : 10 }))
    const short = runsOf(spike, MIN, 'rtt', 20).flat()
    expect(short.length).toBeLessThanOrEqual(20)
    expect(Math.max(...short.map((p) => p.value))).toBe(999)
  })
})
