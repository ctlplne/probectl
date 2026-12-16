// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useContext, useState } from 'react'
import { Field, Select } from '../components'
import { useI18n } from '../i18n/useI18n'
import { TimeContext } from '../time/context'
import { UTC_TIME_ZONE, formatDateTime } from '../time/format'
import { fromZonedInput, toZonedInput } from '../time/zonedInput'
import styles from './IncidentWindowPicker.module.css'
import { presetWindow, type WindowPreset } from './incidentWindow'

/**
 * The evidence window for an incident tool: the incident's own window by
 * default, a wider one around it, the last hour, or a custom range picked in
 * the page's display time zone. Nobody has to type an ISO 8601 timestamp.
 */
export function IncidentWindowPicker({
  subject,
  incident,
  from,
  to,
  onChange,
}: {
  subject: string
  incident: { from: string; to: string }
  from: string
  to: string
  onChange: (from: string, to: string) => void
}) {
  const { t, locale } = useI18n()
  // Cards rendered outside the app shell (an embedded view) read times in UTC.
  const time = useContext(TimeContext)
  const timeZone = time?.timeZone ?? UTC_TIME_ZONE
  const timeZoneLabel = time?.timeZoneLabel ?? UTC_TIME_ZONE
  const format = time?.format ?? ((value: string) => formatDateTime(value, { locale, timeZone }))
  const [preset, setPreset] = useState<WindowPreset>('incident')
  const [fromInput, setFromInput] = useState('')
  const [toInput, setToInput] = useState('')
  const name = `${subject.toLowerCase()}-window`

  const choose = (next: WindowPreset) => {
    setPreset(next)
    if (next === 'custom') {
      setFromInput(toZonedInput(from, timeZone))
      setToInput(toZonedInput(to, timeZone))
      return
    }
    const w = presetWindow(next, incident)
    onChange(w.from, w.to)
  }

  return (
    <div className={styles.picker}>
      <Select
        label={t('timeWindow.label', { subject })}
        name={name}
        value={preset}
        onChange={(event) => choose(event.target.value as WindowPreset)}
        options={[
          { value: 'incident', label: t('timeWindow.incident') },
          { value: 'pad15', label: t('timeWindow.pad15') },
          { value: 'pad60', label: t('timeWindow.pad60') },
          { value: 'lastHour', label: t('timeWindow.lastHour') },
          { value: 'custom', label: t('timeWindow.custom') },
        ]}
      />
      {preset === 'custom' ? (
        <div className={styles.custom}>
          <Field
            label={t('timeWindow.from', { subject, zone: timeZoneLabel })}
            type="datetime-local"
            step="0.001"
            name={`${name}-from`}
            required
            value={fromInput}
            onChange={(event) => {
              setFromInput(event.target.value)
              onChange(fromZonedInput(event.target.value, timeZone), to)
            }}
          />
          <Field
            label={t('timeWindow.to', { subject, zone: timeZoneLabel })}
            type="datetime-local"
            step="0.001"
            name={`${name}-to`}
            required
            value={toInput}
            onChange={(event) => {
              setToInput(event.target.value)
              onChange(from, fromZonedInput(event.target.value, timeZone))
            }}
          />
        </div>
      ) : (
        <p className={styles.span} aria-live="polite">
          {t('timeWindow.span', { from: format(from).text, to: format(to).text })}
        </p>
      )}
    </div>
  )
}
