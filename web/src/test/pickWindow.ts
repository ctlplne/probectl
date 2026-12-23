// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { fireEvent, screen } from '@testing-library/react'
import { toZonedInput } from '../time/zonedInput'

/** Pick an instant in a time field (display zone UTC). */
export function pickTime(field: HTMLElement, instant: string) {
  fireEvent.change(field, { target: { value: toZonedInput(instant, 'UTC') } })
}

/** Choose a custom range in an incident tool's window picker (display zone UTC). */
export function pickCustomWindow(subject: string, from: string, to: string) {
  fireEvent.change(screen.getByLabelText(`${subject} window`), { target: { value: 'custom' } })
  fireEvent.change(screen.getByLabelText(`${subject} from (UTC)`), {
    target: { value: toZonedInput(from, 'UTC') },
  })
  fireEvent.change(screen.getByLabelText(`${subject} to, exclusive (UTC)`), {
    target: { value: toZonedInput(to, 'UTC') },
  })
}
