// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { afterEach, describe, expect, test, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { csvField, csvFileName } from '../viz/pathCsv'

/** jsdom's Blob has no text(); FileReader reads it. */
function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(reader.error ?? new Error('read failed'))
    reader.readAsText(blob)
  })
}

describe('path hop CSV', () => {
  afterEach(() => vi.restoreAllMocks())

  test('quotes what needs quoting and keeps formulas as text', () => {
    expect(csvField('AS64500 TRANSIT, EXAMPLE')).toBe('"AS64500 TRANSIT, EXAMPLE"')
    expect(csvField('say "hi"')).toBe('"say ""hi"""')
    expect(csvField('=HYPERLINK("https://evil.example")')).toBe(
      `"'=HYPERLINK(""https://evil.example"")"`,
    )
    for (const risky of ['+1', '-1', '@SUM(A1)', '\tx', '\rx'])
      expect(csvField(risky).replace(/^"/, '').startsWith("'")).toBe(true)
    expect(csvField(0.12)).toBe('0.12')
    expect(csvField(true)).toBe('true')
    expect(csvField(undefined)).toBe('')
  })

  test('names the file with safe characters only', () => {
    expect(csvFileName('path', 'api.example.com:443', '2026-06-04T12:00:00Z')).toBe(
      'path-api.example.com-443-2026-06-04T12-00-00Z.csv',
    )
    expect(csvFileName('../../x', '')).toBe('..-..-x.csv')
  })

  test('downloads the hop table the reader sees, numbers as served', async () => {
    const user = userEvent.setup()
    const blobs: Blob[] = []
    vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
      blobs.push(blob as Blob)
      return 'blob:probectl-test'
    })
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    renderApp('/path')
    await user.click(await screen.findByRole('button', { name: 'Download CSV' }))
    await waitFor(() => expect(blobs).toHaveLength(1))
    expect(click).toHaveBeenCalledOnce()
    const text = await readBlob(blobs[0])
    const [header, ...rows] = text.trim().split('\r\n')
    expect(header).toBe(
      'hop,branch,responder,destination,hostname,asn,network,prefix,registered_country,city,country,sent,received,loss_ratio,forwarding_loss_ratio,rtt_min_ms,rtt_avg_ms,rtt_max_ms,mpls_labels',
    )
    expect(rows.find((row) => row.includes(',172.16.3.2,'))).toMatch(/,12,11,0\.12,/)
    expect(rows.find((row) => row.includes(',172.16.3.1,'))).toMatch(/,16259$/)
    expect(rows.some((row) => row.includes(',1.1.1.1,true,'))).toBe(true)
  })
})
