// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useContext, useState } from 'react'
import { Field, type FieldProps } from '../components/Input'
import { TimeContext } from './context'
import { UTC_TIME_ZONE } from './format'
import { fromZonedInput, toZonedInput } from './zonedInput'

export interface TimeFieldProps extends Omit<FieldProps, 'type' | 'step' | 'value' | 'onChange'> {
  /** The instant picked (ISO 8601), or '' for none. One that nobody touches stays exactly as given. */
  value: string
  onChange: (instant: string) => void
}

/** A time picked in the page's display time zone, which the hint names, so
 * nobody has to type a timestamp. */
export function TimeField({ value, onChange, hint, ...rest }: TimeFieldProps) {
  const time = useContext(TimeContext)
  const timeZone = time?.timeZone ?? UTC_TIME_ZONE
  const zoneLabel = time?.timeZoneLabel ?? UTC_TIME_ZONE
  // What was typed stays as typed: writing it back in another form would
  // interrupt the next key.
  const [typed, setTyped] = useState({ text: '', instant: '', timeZone })
  const own = typed.text !== '' && typed.instant === value && typed.timeZone === timeZone
  return (
    <Field
      {...rest}
      type="datetime-local"
      step="any"
      hint={
        <>
          {hint ? <>{hint} </> : null}
          {zoneLabel}
        </>
      }
      value={own ? typed.text : toZonedInput(value, timeZone).replace(/(:00)?\.000$/, '')}
      onChange={(event) => {
        const text = event.target.value
        const instant = fromZonedInput(text, timeZone)
        setTyped({ text, instant, timeZone })
        onChange(instant)
      }}
    />
  )
}
