// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

export const UTC_TIME_ZONE = 'UTC'

export type TimeMode = 'preferred' | 'utc'

export interface FormatDateTimeOptions {
  locale?: string
  timeZone?: string
}

export interface FormattedDateTime {
  text: string
  dateTime: string
  timeZone: string
  valid: boolean
}

export function resolveTimeZone(candidate?: string | null): string {
  const trimmed = candidate?.trim()
  if (!trimmed) return UTC_TIME_ZONE
  return isValidTimeZone(trimmed) ? trimmed : UTC_TIME_ZONE
}

export function isValidTimeZone(candidate: string): boolean {
  try {
    new Intl.DateTimeFormat('en', { timeZone: candidate }).format(new Date(0))
    return true
  } catch {
    return false
  }
}

export function formatDateTime(
  value: string | number | Date | undefined | null,
  options: FormatDateTimeOptions = {},
): FormattedDateTime {
  if (value === undefined || value === null || value === '') {
    return { text: '', dateTime: '', timeZone: options.timeZone ?? UTC_TIME_ZONE, valid: false }
  }
  const date = value instanceof Date ? value : new Date(value)
  // The server's zero time stands for one that never was.
  if (date.getTime() === Date.parse('0001-01-01T00:00:00Z')) return formatDateTime(null, options)
  if (Number.isNaN(date.getTime())) {
    return {
      text: String(value),
      dateTime: String(value),
      timeZone: options.timeZone ?? UTC_TIME_ZONE,
      valid: false,
    }
  }
  const timeZone = resolveTimeZone(options.timeZone)
  const locale = options.locale || 'en'
  const text = new Intl.DateTimeFormat(locale, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
    timeZone,
    timeZoneName: 'short',
  }).format(date)
  return { text, dateTime: date.toISOString(), timeZone, valid: true }
}

/** A full hour of the day, written as the times on a page are. */
export function formatHour(hour: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, {
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
    timeZone: UTC_TIME_ZONE,
  }).format(new Date(Date.UTC(2026, 0, 1, hour)))
}

export function shortTimeZoneLabel(timeZone: string): string {
  if (timeZone === UTC_TIME_ZONE) return UTC_TIME_ZONE
  const parts = timeZone.split('/')
  return parts[parts.length - 1]?.split('_').join(' ') || timeZone
}
