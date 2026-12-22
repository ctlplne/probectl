// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

const DAY_SECONDS = 86_400

/**
 * What stands under the ticks of a time axis, in one line and in the zone that the
 * rest of the page shows: 14:05, with seconds only where ticks are closer than a
 * minute, and the date where a new day begins.
 */
export function axisTimes(
  ticks: (number | null)[],
  timeZone: string,
  locale: string | undefined,
): string[] {
  const seconds = ticks.filter((tick) => tick !== null)
  const step =
    seconds.length > 1 ? Math.min(...seconds.slice(1).map((at, i) => at - seconds[i])) : 60
  const clock = new Intl.DateTimeFormat(locale, {
    hour: '2-digit',
    minute: '2-digit',
    ...(step < 60 ? { second: '2-digit' } : {}),
    hourCycle: 'h23',
    timeZone,
  })
  const day = new Intl.DateTimeFormat(locale, { month: 'short', day: 'numeric', timeZone })
  let last = seconds.length > 0 ? day.format(seconds[0] * 1000) : ''
  return ticks.map((tick) => {
    if (tick === null) return ''
    const today = day.format(tick * 1000)
    const label = step >= DAY_SECONDS || today !== last ? today : clock.format(tick * 1000)
    last = today
    return label
  })
}
