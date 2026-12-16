// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// A datetime-local input holds wall-clock time with no zone. These helpers
// read and write it in the app's display time zone (UTC or the user's or
// tenant's zone), so a custom range means what the rest of the page shows.

const pad = (n: number, width = 2) => String(n).padStart(width, '0')

function wallParts(instant: number, timeZone: string) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    hourCycle: 'h23',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).formatToParts(new Date(instant))
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0)
  return {
    year: get('year'),
    month: get('month'),
    day: get('day'),
    hour: get('hour') % 24,
    minute: get('minute'),
    second: get('second'),
  }
}

// The zone's offset from UTC at an instant, in milliseconds.
function zoneOffset(instant: number, timeZone: string): number {
  const w = wallParts(instant, timeZone)
  const asUTC = Date.UTC(w.year, w.month - 1, w.day, w.hour, w.minute, w.second)
  return asUTC - (instant - (((instant % 1000) + 1000) % 1000))
}

/** The datetime-local value (to the millisecond) for an ISO instant in timeZone. */
export function toZonedInput(iso: string, timeZone: string): string {
  const instant = Date.parse(iso)
  if (!Number.isFinite(instant)) return ''
  const w = wallParts(instant, timeZone)
  const ms = ((instant % 1000) + 1000) % 1000
  return `${pad(w.year, 4)}-${pad(w.month)}-${pad(w.day)}T${pad(w.hour)}:${pad(w.minute)}:${pad(w.second)}.${pad(ms, 3)}`
}

/** The ISO instant a datetime-local value names in timeZone, or '' when it is not a time. */
export function fromZonedInput(value: string, timeZone: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/.exec(
    value.trim(),
  )
  if (!m) return ''
  const [, y, mo, d, h, mi, s = '0', frac = '0'] = m
  const wall = Date.UTC(+y, +mo - 1, +d, +h, +mi, +s, Number(frac.padEnd(3, '0')))
  if (!Number.isFinite(wall)) return ''
  // Two passes settle the offset across a daylight-saving change.
  let instant = wall - zoneOffset(wall, timeZone)
  instant = wall - zoneOffset(instant, timeZone)
  return new Date(instant).toISOString()
}
