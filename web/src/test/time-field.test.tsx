// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { expect, test } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { TimeContext } from '../time/context'
import { formatDateTime } from '../time/format'
import { TimeField } from '../time/TimeField'

function Harness({ timeZone, start }: { timeZone: string; start: string }) {
  const [value, setValue] = useState(start)
  return (
    <TimeContext.Provider
      value={{
        mode: 'preferred',
        setMode: () => undefined,
        preferredTimeZone: timeZone,
        timeZone,
        timeZoneLabel: timeZone,
        format: (at) => formatDateTime(at, { locale: 'en', timeZone }),
      }}
    >
      <TimeField label="From" hint="Not included." value={value} onChange={setValue} />
      <output>{value}</output>
    </TimeContext.Provider>
  )
}

test('a time is picked in the zone the page shows, and an untouched one stays exact', () => {
  const exact = '2026-11-01T00:00:00.123456789Z'
  const view = render(<Harness timeZone="Asia/Kolkata" start={exact} />)
  const field = screen.getByLabelText<HTMLInputElement>('From')
  expect(field.type).toBe('datetime-local')
  expect(field.value).toBe('2026-11-01T05:30:00.123')
  expect(field).toHaveAccessibleDescription('Not included. Asia/Kolkata')
  expect(screen.getByRole('status')).toHaveTextContent(exact)

  fireEvent.change(field, { target: { value: '2026-11-01T06:00' } })
  expect(screen.getByRole('status')).toHaveTextContent('2026-11-01T00:30:00.000Z')
  expect(field.value).toBe('2026-11-01T06:00')

  // The same moment, once the page shows another zone.
  view.rerender(<Harness timeZone="UTC" start={exact} />)
  expect(field.value).toBe('2026-11-01T00:30')

  fireEvent.change(field, { target: { value: '' } })
  expect(screen.getByRole('status')).toBeEmptyDOMElement()
})
