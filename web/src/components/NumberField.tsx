// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useState } from 'react'
import { Field, type FieldProps } from './Input'

export interface NumberFieldProps extends Omit<FieldProps, 'value' | 'onChange' | 'type'> {
  value: number
  onValue: (value: number) => void
}

/** A field for a number. It holds what somebody types, and that is nothing at all for a moment: a field that made a 0
 * of it turned the 4 that came next into 04. Left empty, it shows again what counts. */
export function NumberField({ value, onValue, onBlur, ...rest }: NumberFieldProps) {
  const [text, setText] = useState(String(value))
  const [known, setKnown] = useState(value)
  if (known !== value) {
    setKnown(value)
    if (Number(text) !== value) setText(String(value)) // changed by something else than this field
  }
  return (
    <Field
      required
      {...rest}
      type="number"
      value={text}
      onChange={(event) => {
        const typed = event.target.value
        setText(typed)
        if (typed.trim() !== '' && Number.isFinite(Number(typed))) onValue(Number(typed))
      }}
      onBlur={(event) => {
        if (text.trim() === '') setText(String(value))
        onBlur?.(event)
      }}
    />
  )
}
