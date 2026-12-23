// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'
import { Providers } from '../App'
import { IncidentWindowPicker } from '../routes/IncidentWindowPicker'
import { presetWindow, windowOf } from '../routes/incidentWindow'
import { fromZonedInput, toZonedInput } from '../time/zonedInput'

const incident = { from: '2026-11-01T10:00:00.000Z', to: '2026-11-01T10:05:00.000Z' }

test('a datetime-local value round-trips in the display time zone, across a DST change', () => {
  expect(toZonedInput('2026-11-01T10:00:00.250Z', 'UTC')).toBe('2026-11-01T10:00:00.250')
  expect(fromZonedInput('2026-11-01T10:00:00.250', 'UTC')).toBe('2026-11-01T10:00:00.250Z')
  // 1 Nov 2026 01:30 in New York is after the fall-back change (EST, UTC-5).
  expect(fromZonedInput('2026-11-01T12:30', 'America/New_York')).toBe('2026-11-01T17:30:00.000Z')
  expect(fromZonedInput('2026-07-01T12:30', 'America/New_York')).toBe('2026-07-01T16:30:00.000Z')
  expect(toZonedInput('2026-07-01T16:30:00.000Z', 'America/New_York')).toBe(
    '2026-07-01T12:30:00.000',
  )
  expect(toZonedInput('2026-07-01T16:30:00.000Z', 'Asia/Kolkata')).toBe('2026-07-01T22:00:00.000')
  expect(fromZonedInput('not a time', 'UTC')).toBe('')
})

test('an incident covers the time until it ended, and until now while it is open', () => {
  const started_at = '2026-11-01T10:00:00Z'
  const last_seen_at = started_at // seen once
  const now = Date.parse('2026-11-01T10:42:00Z')
  expect(windowOf({ status: 'open', started_at, last_seen_at }, now)).toEqual({
    from: started_at,
    to: '2026-11-01T10:42:00.000Z',
  })
  const over = { status: 'resolved' as const, started_at, last_seen_at }
  const resolved_at = '2026-11-01T10:20:00Z'
  expect(windowOf({ ...over, resolved_at }, now)).toEqual({ from: started_at, to: resolved_at })
  // An empty window measures nothing, and one that ends in the future is refused.
  expect(windowOf(over, now).to).toBe('2026-11-01T10:01:00.000Z')
  expect(windowOf(over, Date.parse('2026-11-01T10:00:20Z')).to).toBe('2026-11-01T10:00:20.000Z')
})

test('presets widen the incident window or take the last hour', () => {
  expect(presetWindow('incident', incident)).toEqual(incident)
  expect(presetWindow('pad15', incident)).toEqual({
    from: '2026-11-01T09:45:00.000Z',
    to: '2026-11-01T10:20:00.000Z',
  })
  expect(presetWindow('pad60', incident)).toEqual({
    from: '2026-11-01T09:00:00.000Z',
    to: '2026-11-01T11:05:00.000Z',
  })
  const now = Date.parse('2026-12-16T12:00:00Z')
  expect(presetWindow('lastHour', incident, now)).toEqual({
    from: '2026-12-16T11:00:00.000Z',
    to: '2026-12-16T12:00:00.000Z',
  })
})

function Harness({ seen }: { seen: { from: string; to: string }[] }) {
  const [win, setWin] = useState(incident)
  return (
    <IncidentWindowPicker
      subject="Impact"
      incident={incident}
      from={win.from}
      to={win.to}
      onChange={(from, to) => {
        seen.push({ from, to })
        setWin({ from, to })
      }}
    />
  )
}

test('the picker defaults to the incident window and needs no typed timestamp', () => {
  const seen: { from: string; to: string }[] = []
  render(
    <Providers>
      <Harness seen={seen} />
    </Providers>,
  )
  const select = screen.getByLabelText<HTMLSelectElement>('Impact window')
  expect(select.value).toBe('incident')
  expect(screen.queryByLabelText(/ISO 8601/)).toBeNull()
  expect(screen.queryByLabelText('Impact from (UTC)')).toBeNull()
  fireEvent.change(select, { target: { value: 'pad15' } })
  expect(seen.at(-1)).toEqual(presetWindow('pad15', incident))
  fireEvent.change(select, { target: { value: 'custom' } })
  const from = screen.getByLabelText<HTMLInputElement>('Impact from (UTC)')
  expect(from.type).toBe('datetime-local')
  expect(from.value).toMatch(/^2026-11-01T09:45/)
  fireEvent.change(from, { target: { value: '2026-11-01T09:50:00.000' } })
  expect(seen.at(-1)).toEqual({ from: '2026-11-01T09:50:00.000Z', to: '2026-11-01T10:20:00.000Z' })
})
