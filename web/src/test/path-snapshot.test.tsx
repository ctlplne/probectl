// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { afterEach, describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { HopNode, Path } from '../api/paths'

afterEach(() => vi.restoreAllMocks())

/** jsdom's Blob has no text(); FileReader reads it. */
function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result))
    reader.onerror = () => reject(reader.error ?? new Error('read failed'))
    reader.readAsText(blob)
  })
}

/** Catches the file the page hands the browser, and the name it suggests. */
function catchDownloads() {
  const files: { name: string; type: string; blob: Blob }[] = []
  let pending: Blob | undefined
  vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
    pending = blob as Blob
    return 'blob:probectl-test'
  })
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    if (pending) files.push({ name: this.download, type: pending.type, blob: pending })
  })
  return files
}

async function downloadSnapshot(hide: boolean) {
  const user = userEvent.setup()
  await screen.findByRole('group', { name: /network path to 1\.1\.1\.1/i })
  const open = screen.getByRole('button', { name: 'Download snapshot' })
  await user.click(open)
  const dialog = screen.getByRole('dialog', { name: 'Download a snapshot' })
  const option = within(dialog).getByRole('checkbox', {
    name: 'Hide private addresses and internal names',
  })
  expect(option).toBeChecked()
  if (!hide) await user.click(option)
  await user.click(within(dialog).getByRole('button', { name: 'Download' }))
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  expect(open).toHaveFocus()
}

const parse = (html: string) => new DOMParser().parseFromString(html, 'text/html')

describe('a path snapshot', () => {
  test('saves the view as one read-only file, with private addresses and internal names hidden', async () => {
    const files = catchDownloads()
    renderApp('/path', { me: { permissions: ['test.read', 'entities.read', 'metrics.read'] } })
    // The page knows the tenant's own device on this route.
    await screen.findAllByText(/Your device/i)
    await downloadSnapshot(true)
    expect(files).toHaveLength(1)
    expect(files[0].name).toBe('path-snapshot-1.1.1.1-20260604T120000Z.html')
    expect(files[0].type).toBe('text/html;charset=utf-8')
    const html = await readBlob(files[0].blob)
    const doc = parse(html)
    expect(
      doc.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute('content'),
    ).toContain("default-src 'none'")
    expect(html).not.toMatch(/<script/i)
    expect(doc.title).toBe('Path to 1.1.1.1')
    const article = doc.querySelector('article[data-path-snapshot]')
    expect(article?.querySelector('h1')?.textContent).toBe('Path to 1.1.1.1')
    expect(article?.querySelector('svg[role="group"]')?.getAttribute('aria-label')).toMatch(
      /network path to 1\.1\.1\.1 from 2 vantages/i,
    )
    expect(article?.querySelector('section[aria-label="Where it breaks"]')?.textContent).toMatch(
      /Loss starts at private-\d/,
    )
    expect(article?.querySelectorAll('table caption')).toHaveLength(2)
    expect(
      article?.querySelector('section[aria-label="Traceroute text"] pre')?.textContent,
    ).toMatch(/Vantage 1 → 1\.1\.1\.1/)
    expect(article?.textContent).toContain(
      'Private addresses are shown as private-1, private-2 and so on, and agent, device and test names are left out.',
    )
    // Public hops stay; nothing private or internal is anywhere in the file.
    expect(html).toContain('192.0.2.9')
    for (const hidden of [
      '10.0.0.1',
      '172.16.3.2',
      '10.20.0.1',
      'agent-1',
      'edge-dns',
      'core-rtr-2',
    ])
      expect(html).not.toContain(hidden)
    // Nothing in it claims to be a control.
    expect(article?.querySelector('[role="button"], [tabindex], button, input, a[href]')).toBeNull()
  })

  test('keeps every address and name when the reader asks it to', async () => {
    const files = catchDownloads()
    renderApp('/path', { me: { permissions: ['test.read', 'entities.read', 'metrics.read'] } })
    await screen.findAllByText(/Your device/i)
    await downloadSnapshot(false)
    const html = await readBlob(files[0].blob)
    for (const kept of ['10.0.0.1', '172.16.3.2', 'agent-1', 'edge-dns', 'core-rtr-2'])
      expect(html).toContain(kept)
    expect(html).not.toContain('private-1')
    expect(parse(html).querySelector('dl')?.textContent).toContain('Testedge-dns')
  })

  test('writes a hostile router name as text, never as markup', async () => {
    const files = catchDownloads()
    const hop = (ip: string, hostname?: string): HopNode => ({
      ip,
      sent: 3,
      received: 3,
      loss_ratio: 0,
      rtt_min_ms: 1,
      rtt_avg_ms: 1,
      rtt_max_ms: 1,
      ...(hostname ? { hostname } : {}),
    })
    const nodes = [hop('192.0.2.1', '<img src=x onerror=alert(1)>.example'), hop('1.1.1.1')]
    const path: Path = {
      target: '1.1.1.1',
      target_ip: '1.1.1.1',
      mode: 'icmp',
      max_hops: 30,
      trace_count: 3,
      destination_reached: true,
      vantage: 'control_plane',
      hops: nodes.map((node, i) => ({ ttl: i + 1, nodes: [node] })),
      links: [{ ttl: 1, from: '192.0.2.1', to: '1.1.1.1' }],
    }
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [
              {
                id: 't1',
                name: 'dns',
                type: 'icmp',
                target: '1.1.1.1',
                interval_seconds: 60,
                enabled: true,
              },
            ],
          })
        if (p === '/v1/tests/t1/path') return jsonResponse(path)
        if (p === '/v1/tests/t1/path/history') return jsonResponse({ items: [] })
        if (p === '/v1/tests/t1/path/overlay')
          return jsonResponse({
            test_id: 't1',
            target: '1.1.1.1',
            truncated: false,
            items: [
              {
                vantage: 'control_plane',
                label: 'Control plane',
                round_id: 'r1',
                observed_at: '2026-12-20T09:00:00Z',
                path,
              },
            ],
          })
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    await downloadSnapshot(true)
    const html = await readBlob(files[0].blob)
    // Parsed as a browser would: the name is text, nowhere an element or a handler.
    const doc = parse(html)
    expect(doc.querySelector('img, [onerror]')).toBeNull()
    expect(doc.body.textContent).toContain('<img src=x onerror=alert(1)>.example')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;.example')
  })
})
