// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { VizNode } from './layout'

/** The hop table's columns, written for a spreadsheet: numbers as the API
 * served them, never rounded or localised. */
const HEADER = [
  'hop',
  'branch',
  'responder',
  'destination',
  'hostname',
  'asn',
  'network',
  'prefix',
  'registered_country',
  'city',
  'country',
  'sent',
  'received',
  'loss_ratio',
  'forwarding_loss_ratio',
  'rtt_min_ms',
  'rtt_avg_ms',
  'rtt_max_ms',
  'mpls_labels',
]

/**
 * One CSV field (RFC 4180). Registry names, hostnames and other open-data
 * text are untrusted: a field a spreadsheet would read as a formula (one
 * that starts with =, +, -, @, a tab or a carriage return) is written with
 * a leading apostrophe so it stays text.
 */
export function csvField(value: string | number | boolean | undefined): string {
  if (value === undefined) return ''
  let text = String(value)
  if (typeof value === 'string' && /^[=+\-@\t\r]/.test(text)) text = `'${text}`
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

/** A table of results as CSV: every value as the server gave it, never rounded or localised. A byte order
 * mark tells Excel that names may have letters of any language. */
export function tableCSV(
  columns: readonly string[],
  rows: readonly Readonly<Record<string, unknown>>[],
): string {
  const text = (value: unknown) =>
    csvField(
      value === null || value === undefined
        ? undefined
        : typeof value === 'object'
          ? JSON.stringify(value)
          : (value as string | number | boolean),
    )
  const lines = [columns.map(csvField), ...rows.map((row) => columns.map((key) => text(row[key])))]
  return `\uFEFF${lines.map((line) => line.join(',')).join('\r\n')}\r\n`
}

/** The given hop table rows as CSV, one line per responder. */
export function hopTableCSV(rows: readonly VizNode[]): string {
  const lines = [HEADER.join(',')]
  for (const row of rows) {
    const hop = row.node
    const network = hop?.network
    lines.push(
      [
        row.ttl,
        row.branchLabel,
        row.ip,
        row.isDestination,
        hop?.hostname,
        network?.asn,
        network?.name,
        network?.prefix,
        network?.country,
        hop?.geo?.city,
        hop?.geo?.country,
        hop?.sent,
        hop?.received,
        hop?.loss_ratio,
        hop?.forwarding_loss_ratio,
        hop?.rtt_min_ms,
        hop?.rtt_avg_ms,
        hop?.rtt_max_ms,
        hop?.mpls?.map((label) => label.label).join(' '),
      ]
        .map(csvField)
        .join(','),
    )
  }
  return `${lines.join('\r\n')}\r\n`
}

/** A file name made only of safe characters, with the given extension. */
export function safeFileName(extension: string, ...parts: string[]): string {
  const name = parts
    .filter(Boolean)
    .join('-')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
  return `${name || 'path'}.${extension}`
}

/** A CSV file name made only of safe characters. */
export function csvFileName(...parts: string[]): string {
  return safeFileName('csv', ...parts)
}

/** Hands the browser a file to save; nothing is stored or sent anywhere. */
export function downloadFile(fileName: string, type: string, text: string) {
  const href = URL.createObjectURL(new Blob([text], { type }))
  try {
    const link = document.createElement('a')
    link.href = href
    link.download = fileName
    link.click()
  } finally {
    URL.revokeObjectURL(href)
  }
}

/** Hands the browser a CSV file to save. */
export function downloadCSV(fileName: string, text: string) {
  downloadFile(fileName, 'text/csv;charset=utf-8', text)
}
