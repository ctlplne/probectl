// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { coldFetch, defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'
import { pivotHref } from '../routes/pivotContext'

describe('plane workspaces', () => {
  test('says that it is loading, and no number, before anything has arrived', async () => {
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) =>
      pathOf(input) === '/v1/me' ? defaultFetch()(input, init) : new Promise<Response>(() => {}),
    )
    renderApp('/planes/flow')
    const traffic = await screen.findByRole('button', { name: 'Open Flow analytics: loading' })
    expect(traffic).toHaveTextContent('…')
    expect(screen.queryByText('waiting for telemetry')).toBeNull()
    expect(screen.queryByText('0 bps')).toBeNull()
  })

  test('compares one observed syslog pattern over the latest completed UTC hour', async () => {
    const pattern = 'a'.repeat(64)
    const requestPath = '/v1/device/syslog/patterns'
    const initialFrom = '2026-06-04T11:34:56.000Z'
    const initialTo = '2026-06-04T12:34:56.000Z'
    const refreshFrom = '2026-06-04T12:06:00.000Z'
    const refreshTo = '2026-06-04T13:06:00.000Z'
    const completedFrom = '2026-06-04T11:00:00.000Z'
    const completedTo = '2026-06-04T12:00:00.000Z'
    const fallback = defaultFetch()
    const requests: Record<string, string>[] = []
    let now = Date.parse(initialTo)
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now)
    try {
      vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) !== requestPath) return fallback(input, init)
        const raw = input instanceof Request ? input.url : String(input)
        const params = new URL(raw, 'https://probectl.test').searchParams
        requests.push(Object.fromEntries(params))
        const from = params.get('from')
        const to = params.get('to')
        const compared = params.has('frequency')
        const refreshed = from === refreshFrom
        return Promise.resolve(
          jsonResponse({
            from,
            to,
            indexed_rows: refreshed ? 9 : 7,
            unindexed_rows: 2,
            total_patterns: 1,
            patterns: [
              {
                id: pattern,
                version: 1,
                kind: 'link_down',
                count: refreshed ? 9 : 7,
                first_at: from,
                last_at: new Date(Date.parse(to ?? initialTo) - 1).toISOString(),
              },
            ],
            ...(compared && from === completedFrom
              ? {
                  frequency: {
                    state: 'up',
                    comparable_weeks: 3,
                    required_weeks: 3,
                    band: { current: '7', lower: '2', upper: '5', median: '3', robust_spread: '1' },
                  },
                }
              : {}),
          }),
        )
      })

      renderApp('/planes/device')
      const table = await screen.findByRole('table', { name: 'Syslog patterns' })
      expect(requests).toContainEqual({ from: initialFrom, to: initialTo })
      expect(requests.every(({ frequency }) => frequency === undefined)).toBe(true)
      expect(within(table).getByText('Interface down')).toBeInTheDocument()
      expect(within(table).getByTitle(pattern)).toHaveTextContent(pattern.slice(0, 12))
      expect(within(table).getByRole('cell', { name: '7' })).toBeInTheDocument()
      expect(screen.getByText('2 retained events have no indexed pattern.')).toBeInTheDocument()

      const user = userEvent.setup()
      const compare = within(table).getByRole('button', { name: 'Compare' })
      expect(compare).toHaveAttribute('aria-pressed', 'false')
      await user.click(compare)
      const weekly = await screen.findByRole('region', { name: 'Weekly frequency' })
      expect(
        await within(weekly).findByText('Frequency is above the expected range.'),
      ).toBeInTheDocument()
      expect(within(weekly).getByText('3 comparable weeks, 3 required')).toBeInTheDocument()
      expect(within(weekly).getByText('7 observations, expected range 2 to 5')).toBeInTheDocument()
      expect(requests).toContainEqual({
        from: completedFrom,
        to: completedTo,
        pattern_id: pattern,
        frequency: 'weekly',
      })
      expect(compare).toHaveAttribute('aria-pressed', 'true')

      await user.click(compare)
      expect(screen.queryByRole('region', { name: 'Weekly frequency' })).not.toBeInTheDocument()
      expect(compare).toHaveAttribute('aria-pressed', 'false')

      now = Date.parse(refreshTo)
      const card = screen.getByRole('heading', { name: 'Syslog patterns' }).closest('section')
      if (!card) throw new Error('missing syslog pattern card')
      await user.click(within(card).getByRole('button', { name: 'Refresh' }))
      const refreshed = await screen.findByRole('table', { name: 'Syslog patterns' })
      expect(await within(refreshed).findByRole('cell', { name: '9' })).toBeInTheDocument()
      expect(requests).toContainEqual({ from: refreshFrom, to: refreshTo })

      await user.click(within(refreshed).getByRole('button', { name: 'Compare' }))
      const unavailable = await screen.findByRole('region', { name: 'Weekly frequency' })
      expect(
        await within(unavailable).findByText('Syslog patterns are unavailable'),
      ).toBeInTheDocument()
      expect(requests).toContainEqual({
        from: completedTo,
        to: '2026-06-04T13:00:00.000Z',
        pattern_id: pattern,
        frequency: 'weekly',
      })
    } finally {
      clock.mockRestore()
    }
  })

  test('prioritizes the active workspace over redundant overview cards on mobile', async () => {
    renderApp('/planes/flow')

    expect(
      await screen.findByRole('list', {
        name: /per-exporter flow ingest quality receipts/i,
      }),
    ).toBeInTheDocument()
    expect(document.querySelector('[data-plane-overview]')).toBeInTheDocument()

    const css = readFileSync(resolve(process.cwd(), 'src/routes/planes.module.css'), 'utf8')
    const mobile = css.slice(css.indexOf('@media (max-width: 40rem)'))
    expect(mobile).toMatch(/\.overview\s*\{\s*order:\s*1;\s*\}/)
    expect(mobile).toMatch(/\.explain\s*\{\s*order:\s*2;\s*\}/)
  })

  test('names a refused flow sender and what to do about it', async () => {
    const base = defaultFetch()
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await base(input, init)
      if (pathOf(input) !== '/v1/flows/ingest-quality') return res
      const body = (await res.json()) as { items: Record<string, unknown>[] }
      return jsonResponse({
        ...body,
        items: [
          {
            ...body.items[0],
            exporter_address: '192.0.2.77',
            protocol: 'netflow',
            state: 'refused',
            reason: 'sender_not_allowed',
            next_action: 'add_sender_to_allowed_sources',
          },
        ],
      })
    })
    renderApp('/planes/flow')
    const receipts = await screen.findByRole('list', {
      name: /per-exporter flow ingest quality receipts/i,
    })
    expect(within(receipts).getByText('Refused')).toBeInTheDocument()
    expect(
      within(receipts).getByText(
        /press Allow at “Routers” on this page.*needs 192\.0\.2\.77 in its allowed_sources/i,
      ),
    ).toBeInTheDocument()
  })

  test('renders native BGP, flow, device, and eBPF tabs', async () => {
    renderApp('/planes')

    expect(await screen.findByRole('heading', { name: /planes/i })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: 'BGP' })).toHaveAttribute('aria-selected', 'true')
    expect(await screen.findByRole('table', { name: /bgp routing edges/i })).toBeInTheDocument()

    await userEvent.click(screen.getByRole('tab', { name: 'Flow' }))
    const flowQuality = await screen.findByRole('list', {
      name: /per-exporter flow ingest quality receipts/i,
    })
    expect(within(flowQuality).getByText('2001:db8:100:200::1234')).toBeInTheDocument()
    expect(within(flowQuality).getByText('Healthy')).toBeInTheDocument()
    expect(within(flowQuality).getByText('Degraded')).toBeInTheDocument()
    expect(
      within(flowQuality).getByText('Verify template export on this configured exporter.'),
    ).toBeInTheDocument()
    expect(
      within(flowQuality)
        .getByText('Continue monitoring; no change is recommended.')
        .closest('[data-action-tone]'),
    ).toHaveAttribute('data-action-tone', 'healthy')
    expect(
      within(flowQuality)
        .getByText('Verify template export on this configured exporter.')
        .closest('[data-action-tone]'),
    ).toHaveAttribute('data-action-tone', 'degraded')
    expect(within(flowQuality).queryByRole('table')).not.toBeInTheDocument()
    const topTalkers = await screen.findByRole('table', { name: /flow top talkers/i })
    expect(within(topTalkers).getByText('10.0.0.10')).toBeInTheDocument()
    expect(within(topTalkers).getByText('2 routers')).toBeInTheDocument()
    expect(within(topTalkers).getByText('1 router')).toBeInTheDocument()
    expect(
      screen.getByText(/traffic that passes several of your routers counts once/i),
    ).toBeVisible()
    expect(
      within(topTalkers).getByRole('button', {
        name: 'Show them: the 2 routers that saw 10.0.0.10 → checkout',
      }),
    ).toBeInTheDocument()
    expect(
      within(topTalkers).getByRole('button', {
        name: 'Show it: the router that saw 10.0.0.20 → payments',
      }),
    ).toBeInTheDocument()
    const mobileTopTalkers = document.querySelector<HTMLElement>('[data-flow-top-mobile]')
    if (!mobileTopTalkers) throw new Error('missing mobile Flow top-talkers list')
    expect(mobileTopTalkers).toHaveAttribute('aria-label', 'Flow top talkers')
    const mobileRecords = mobileTopTalkers.querySelectorAll<HTMLElement>(
      '[data-flow-top-mobile-record]',
    )
    expect(mobileRecords).toHaveLength(2)
    for (const record of mobileRecords) {
      for (const field of ['contributor', 'bytes', 'packets', 'flows', 'observation']) {
        expect(record.querySelector(`[data-flow-top-field="${field}"]`)).toBeInTheDocument()
      }
    }
    expect(within(mobileTopTalkers).getByText('2 routers')).toBeInTheDocument()
    expect(within(mobileTopTalkers).getByText('1 router')).toBeInTheDocument()
    expect(mobileTopTalkers.querySelectorAll('[data-flow-exporter-action]')).toHaveLength(2)

    await userEvent.click(screen.getByRole('tab', { name: 'Device' }))
    const deviceNodes = await screen.findByRole('table', { name: /topology device nodes/i })
    expect(deviceNodes).toBeInTheDocument()
    expect(within(deviceNodes).getByText('edge-r1')).toBeInTheDocument()
    const physicalNeighbors = await screen.findByRole('table', {
      name: /lldp and cdp physical adjacency evidence/i,
    })
    expect(within(physicalNeighbors).getByText('leaf-1')).toBeInTheDocument()
    expect(within(physicalNeighbors).getByText('LLDP')).toBeInTheDocument()
    expect(within(physicalNeighbors).getByText('95%')).toBeInTheDocument()
    // DPR-295: the page shows what the devices report, not only their names.
    await userEvent.click(await screen.findByRole('button', { name: 'Counters since restart' }))
    const ports = await screen.findByRole('table', { name: /interface counters/i })
    const port = within(ports).getByText('Gi0/1').closest('tr')
    if (!port) throw new Error('missing Gi0/1 row')
    expect(within(port).getByText('edge-r1')).toBeInTheDocument()
    expect(within(port).getByText('up')).toBeInTheDocument()
    expect(within(port).getByText('123,456,789')).toBeInTheDocument()
    expect(within(port).getAllByText('Not reported').length).toBeGreaterThan(0)
    const health = screen.getByRole('table', { name: /device health samples/i })
    const deviceHealth = within(health).getByText('edge-r1').closest('tr')
    if (!deviceHealth) throw new Error('missing edge-r1 health row')
    expect(within(deviceHealth).getByText(/ · SNMP$/)).toBeInTheDocument()
    expect(within(deviceHealth).queryByText(/93784/)).not.toBeInTheDocument()
    const collectionOutcomes = await screen.findByRole('list', {
      name: /per-target device collection outcome receipts/i,
    })
    expect(within(collectionOutcomes).getAllByText('edge-r1.internal')).toHaveLength(2)
    expect(within(collectionOutcomes).getByText('Failed')).toBeInTheDocument()
    expect(within(collectionOutcomes).getByText('Healthy, empty')).toBeInTheDocument()
    expect(within(collectionOutcomes).getByText('The protocol read failed.')).toBeInTheDocument()
    expect(
      within(collectionOutcomes).getByText('Verify local access to the configured target.'),
    ).toBeInTheDocument()
    expect(within(collectionOutcomes).queryByRole('table')).not.toBeInTheDocument()
    const deviceCoverage = screen
      .getByRole('heading', { name: /device coverage/i })
      .closest('section')
    if (!deviceCoverage) throw new Error('missing device coverage card')
    expect(within(deviceCoverage).getByText('Device nodes').nextElementSibling).toHaveTextContent(
      /^2$/,
    )
    expect(within(deviceCoverage).getByText('Physical links').nextElementSibling).toHaveTextContent(
      /^1$/,
    )
    expect(await screen.findByRole('table', { name: /device syslog events/i })).toBeInTheDocument()
    expect(screen.getByText('Interface Gi0/1 down')).toBeInTheDocument()
    const configVersions = await screen.findByRole('table', { name: /device config versions/i })
    expect(within(configVersions).getByText('changed')).toBeInTheDocument()
    expect(within(configVersions).getByText('baseline')).toBeInTheDocument()
    const mobileConfigs = document.querySelector<HTMLElement>('[data-config-versions-mobile]')
    if (!mobileConfigs) throw new Error('missing mobile config-version list')
    expect(mobileConfigs).toHaveAttribute('aria-label', 'Device config versions')
    expect(mobileConfigs.querySelectorAll('[data-config-version-mobile-record]')).toHaveLength(2)
    expect(
      within(mobileConfigs).getByRole('button', {
        name: 'Compare edge-r1 version 2 with version 1',
        hidden: true,
      }),
    ).toBeInTheDocument()
    const compareConfig = within(configVersions).getByRole('button', {
      name: 'Compare edge-r1 version 2 with version 1',
    })
    await userEvent.click(compareConfig)
    const comparison = await screen.findByRole('dialog', {
      name: 'edge-r1: version 1 → 2',
    })
    expect(
      within(comparison).getByText(
        'Compared deterministically from content redacted before archival. No device was contacted and no configuration can be changed here.',
      ),
    ).toBeInTheDocument()
    expect(within(comparison).getByText('2 removed')).toBeInTheDocument()
    expect(within(comparison).getByText('2 added')).toBeInTheDocument()
    const diffTable = within(comparison).getByRole('table', {
      name: /redacted device config line comparison/i,
    })
    expect(within(diffTable).getByText('description checkout uplink')).toBeInTheDocument()
    expect(within(diffTable).getByText('description payments uplink')).toBeInTheDocument()
    expect(within(diffTable).getByText(/community \[REDACTED\]/)).toBeInTheDocument()
    expect(diffTable.querySelectorAll('[data-config-diff-row="removed"]')).toHaveLength(2)
    expect(diffTable.querySelectorAll('[data-config-diff-row="added"]')).toHaveLength(2)
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await waitFor(() => expect(compareConfig).toHaveFocus())

    await userEvent.click(screen.getByRole('tab', { name: 'eBPF' }))
    const ebpf = await screen.findByRole('table', { name: /ebpf service edges/i })
    expect(within(ebpf).getByText('checkout')).toBeInTheDocument()
  })

  test('cold device evidence and physical-link coverage remain honestly empty', async () => {
    vi.stubGlobal('fetch', coldFetch())
    renderApp('/planes/device')

    expect(await screen.findByText('No physical neighbors observed')).toBeInTheDocument()
    expect(await screen.findByText('No collection receipts yet')).toBeInTheDocument()
    expect(await screen.findByText('No device telemetry yet')).toBeInTheDocument()
    expect(screen.queryByText('leaf-1')).not.toBeInTheDocument()
    const deviceCoverage = screen
      .getByRole('heading', { name: /device coverage/i })
      .closest('section')
    if (!deviceCoverage) throw new Error('missing device coverage card')
    expect(within(deviceCoverage).getByText('Device nodes').nextElementSibling).toHaveTextContent(
      /^0$/,
    )
    expect(within(deviceCoverage).getByText('Physical links').nextElementSibling).toHaveTextContent(
      /^0$/,
    )
  })

  test('does not guess a config predecessor when exact authorized content is absent', async () => {
    const fallback = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
        pathOf(input) === '/v1/device/configs'
          ? Promise.resolve(
              jsonResponse({
                items: [
                  {
                    id: 'config-orphan',
                    device: 'edge-r1',
                    version: 2,
                    content: 'hostname edge-r1\n[REDACTED]',
                    content_hash: 'hash-current',
                    previous_hash: 'hash-not-returned',
                    drifted: true,
                    archived_at: '2026-06-04T12:00:00Z',
                  },
                ],
                archive_running: true,
              }),
            )
          : fallback(input, init),
      ),
    )
    renderApp('/planes/device')

    const versions = await screen.findByRole('table', { name: /device config versions/i })
    expect(within(versions).getByText('Prior redacted content unavailable')).toBeInTheDocument()
    expect(
      within(versions).queryByRole('button', { name: /compare edge-r1/i }),
    ).not.toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  test('localizes the redacted config comparison and keeps evidence LTR in RTL', async () => {
    const spanish = renderApp('/planes/device', { locale: 'es' })
    const spanishVersions = await screen.findByRole('table', {
      name: 'Versiones de configuración de dispositivos',
    })
    await userEvent.click(
      within(spanishVersions).getByRole('button', {
        name: 'Comparar la versión 2 de edge-r1 con la versión 1',
      }),
    )
    const spanishDialog = await screen.findByRole('dialog', {
      name: 'edge-r1: versión 1 → 2',
    })
    expect(
      within(spanishDialog).getByRole('table', {
        name: 'Comparación de líneas censuradas de configuración del dispositivo',
      }),
    ).toBeInTheDocument()
    expect(within(spanishDialog).getByText('2 añadidas')).toBeInTheDocument()
    spanish.unmount()

    renderApp('/planes/device', { locale: 'ar' })
    const arabicVersions = await screen.findByRole('table', {
      name: 'إصدارات إعدادات الأجهزة',
    })
    await userEvent.click(
      within(arabicVersions).getByRole('button', {
        name: 'قارن الإصدار 2 للجهاز edge-r1 بالإصدار 1',
      }),
    )
    const arabicDialog = await screen.findByRole('dialog', {
      name: 'edge-r1: الإصدار 1 ← 2',
    })
    expect(document.documentElement.dir).toBe('rtl')
    expect(
      within(arabicDialog).getByRole('table', {
        name: 'مقارنة أسطر إعدادات الجهاز المنقحة',
      }),
    ).toBeInTheDocument()
    expect(arabicDialog.querySelector('[dir="ltr"][tabindex="0"]')).toBeInTheDocument()
  })

  test('opens an exact incident config pair outside the ordinary five-row archive', async () => {
    const fallback = defaultFetch()
    const newer = Array.from({ length: 5 }, (_, index) => ({
      id: `newer-${index}`,
      device: `other-${index}`,
      version: 1,
      content: `hostname other-${index}`,
      content_hash: `newer-hash-${index}`,
      drifted: false,
      archived_at: `2026-06-04T12:0${index}:00Z`,
    }))
    const exactPair = [
      {
        id: 'config-2',
        device: 'edge-r1',
        version: 2,
        content: 'hostname edge-r1\nno shutdown',
        content_hash: 'hash-current',
        previous_hash: 'hash-previous',
        drifted: true,
        archived_at: '2026-06-04T11:00:00Z',
      },
      {
        id: 'config-1',
        device: 'edge-r1',
        version: 1,
        content: 'hostname edge-r1\nshutdown',
        content_hash: 'hash-previous',
        drifted: false,
        archived_at: '2026-06-04T10:00:00Z',
      },
    ]
    const fetcher = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (pathOf(input) !== '/v1/device/configs') return fallback(input, init)
      const raw =
        typeof input === 'string' ? input : input instanceof URL ? input.href : String(input)
      const query = new URL(raw, 'http://probectl.invalid').searchParams
      const exactIDs = query.getAll('id')
      return Promise.resolve(
        jsonResponse({
          items:
            exactIDs.length === 2 && exactIDs.includes('config-2') && exactIDs.includes('config-1')
              ? exactPair
              : newer,
          archive_running: true,
        }),
      )
    })
    vi.stubGlobal('fetch', fetcher)
    const href = pivotHref(
      '/planes/device',
      {
        incidentId: 'incident-1',
        from: '2026-06-04T10:00:00Z',
        to: '2026-06-04T13:00:00Z',
        filters: { severity: 'warning' },
        selection: { kind: 'evidence', id: 'device-config:config-2' },
        returnTo: '/incidents?incident=incident-1',
        expiresAt: '2099-01-01T00:00:00Z',
      },
      { config: 'config-2', previous_config: 'config-1' },
    )
    renderApp(href)

    const versions = await screen.findByRole('table', { name: /device config versions/i })
    expect(within(versions).queryByText('edge-r1')).not.toBeInTheDocument()
    const dialog = await screen.findByRole('dialog', { name: 'edge-r1: version 1 → 2' })
    expect(within(dialog).getByText('no shutdown')).toBeInTheDocument()
    expect(
      fetcher.mock.calls
        .filter(([input]) => pathOf(input) === '/v1/device/configs')
        .map(([input]) => {
          const raw =
            typeof input === 'string' ? input : input instanceof URL ? input.href : String(input)
          const query = new URL(raw, 'http://probectl.invalid').searchParams
          return { limit: query.get('limit'), ids: query.getAll('id') }
        }),
    ).toEqual(
      expect.arrayContaining([
        { limit: '5', ids: [] },
        { limit: '2', ids: ['config-2', 'config-1'] },
      ]),
    )
  })

  test('fails closed when a config pivot does not name the exact predecessor', async () => {
    const href = pivotHref(
      '/planes/device',
      {
        incidentId: 'incident-1',
        from: '2026-06-04T10:00:00Z',
        to: '2026-06-04T13:00:00Z',
        filters: { severity: 'warning' },
        selection: { kind: 'evidence', id: 'device-config:config-2' },
        returnTo: '/incidents?incident=incident-1',
        expiresAt: '2099-01-01T00:00:00Z',
      },
      { config: 'config-2', previous_config: 'config-does-not-match' },
    )
    renderApp(href)

    await screen.findByRole('table', { name: /device config versions/i })
    await waitFor(() => {
      expect(screen.queryByText('Loading config archive...')).not.toBeInTheDocument()
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    })
  })

  test('cold flow ingest remains honestly empty', async () => {
    vi.stubGlobal('fetch', coldFetch())
    renderApp('/planes/flow')

    expect(await screen.findByText('No flow ingest receipts yet')).toBeInTheDocument()
    expect(screen.queryByText('Healthy')).not.toBeInTheDocument()
  })

  test('Spanish physical-neighbor copy is natural across populated, unavailable, and empty states', async () => {
    const populated = renderApp('/planes/device', { locale: 'es' })

    expect(await screen.findByRole('heading', { name: 'Vecinos físicos' })).toBeInTheDocument()
    expect(
      screen.getByText(/dispositivos configurados explícitamente.*nunca realiza un escaneo/i),
    ).toBeInTheDocument()
    expect(
      await screen.findByRole('table', {
        name: 'Evidencia de adyacencia física LLDP y CDP',
      }),
    ).toBeInTheDocument()
    expect(screen.getByText(/Las instantáneas conservan evidencia obsoleta/i)).toBeInTheDocument()
    populated.unmount()

    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      if (pathOf(input) === '/v1/device/neighbors') {
        return Promise.resolve(
          jsonResponse({
            contract_version: 'probectl.device-neighbors/v1',
            items: [],
            collection_running: false,
            effective_limit: 100,
            truncated: false,
            as_of: '2026-06-04T12:00:00Z',
            retention: {
              max_per_device: 256,
              max_per_tenant: 16384,
              stale_retention_hours: 24,
            },
          }),
        )
      }
      return fallback(input, init)
    })
    const unavailable = renderApp('/planes/device', { locale: 'es' })

    expect(await screen.findByText('Colección de vecinos no disponible')).toBeInTheDocument()
    expect(screen.getByText(/almacén LLDP\/CDP.*estado de la topología/i)).toBeInTheDocument()
    unavailable.unmount()

    vi.stubGlobal('fetch', coldFetch())
    renderApp('/planes/device', { locale: 'es' })

    expect(await screen.findByText('No se observaron vecinos físicos')).toBeInTheDocument()
    expect(screen.getByText(/vacío explícito/i)).toBeInTheDocument()
  })

  // D-60: the Device page lists the tenant's stored, authenticated SNMP traps.
  test('lists the SNMP traps the traps API returns', async () => {
    renderApp('/planes/device')

    const table = await screen.findByRole('table', {
      name: 'Authenticated SNMP traps, newest first',
    })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(1)
    const trap = within(rows[0])
    expect(trap.getByText('10.0.0.1')).toBeInTheDocument()
    expect(trap.getByText('device-agent-1')).toBeInTheDocument()
    expect(trap.getByText('linkDown')).toBeInTheDocument()
    expect(trap.getByText('.1.3.6.1.6.3.1.1.5.3')).toBeInTheDocument()
    expect(trap.getByText('ifIndex.2 = 2')).toBeInTheDocument()
    expect(trap.getByText('ifOperStatus.2 = 2')).toBeInTheDocument()
    expect(trap.getByText('SNMPv3')).toBeInTheDocument()
    // The sysUpTime / snmpTrapOID header varbinds say nothing about the event.
    expect(trap.queryByText(/9378400/)).not.toBeInTheDocument()
    expect(
      screen.getByText('Traps are kept for 30 days, at most 10,000 per tenant.'),
    ).toBeInTheDocument()
  })

  test('SNMP trap copy is localized across populated, unavailable, and empty states', async () => {
    const arabic = renderApp('/planes/device', { locale: 'ar' })
    expect(await screen.findByRole('heading', { name: 'تنبيهات SNMP (Traps)' })).toBeInTheDocument()
    arabic.unmount()

    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      if (pathOf(input) === '/v1/device/traps') {
        return Promise.resolve(
          jsonResponse({
            contract_version: 'probectl.device-traps/v1',
            items: [],
            collection_running: false,
            effective_limit: 50,
            truncated: false,
            as_of: '2026-06-04T12:00:00Z',
            retention: { max_per_tenant: 10000, retention_days: 30, max_varbinds: 64 },
          }),
        )
      }
      return fallback(input, init)
    })
    const unavailable = renderApp('/planes/device', { locale: 'es' })
    expect(await screen.findByText('Almacenamiento de traps no disponible')).toBeInTheDocument()
    unavailable.unmount()

    vi.stubGlobal('fetch', coldFetch())
    renderApp('/planes/device')
    expect(await screen.findByText('No SNMP traps received')).toBeInTheDocument()
  })

  test('renders BGP AS-path arcs with a table fallback', async () => {
    renderApp('/planes/bgp')

    expect(
      await screen.findByRole('img', { name: /bgp as-path arc view with 1 of 1/i }),
    ).toBeInTheDocument()
    expect(screen.getByText(/showing 1 of 1 routing relationships/i)).toBeInTheDocument()
    const table = screen.getByRole('table', { name: /bgp routing edges/i })
    expect(within(table).getByText('AS64500')).toBeInTheDocument()
    expect(within(table).getByText('203.0.113.0/24')).toBeInTheDocument()
  })

  // DPR-293: the BGP page answers "us or the internet?" with the tenant's
  // routing anomalies from GET /v1/bgp/events, not only the routing graph.
  test('lists the routing anomalies the BGP events API returns', async () => {
    renderApp('/planes/bgp')

    const anomalies = await screen.findByRole('table', { name: 'BGP routing anomalies' })
    const rows = within(anomalies).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(2)
    const hijack = within(rows[0])
    expect(hijack.getByText('Possible hijack')).toBeInTheDocument()
    expect(hijack.getByText('203.0.113.0/24')).toBeInTheDocument()
    expect(hijack.getByText('AS65021')).toBeInTheDocument()
    expect(hijack.getByText('AS64500')).toBeInTheDocument()
    expect(hijack.getByText('64511 65021')).toBeInTheDocument()
    expect(hijack.getByText('rrc00')).toBeInTheDocument()
    expect(hijack.getByText('Invalid')).toBeInTheDocument()
    const change = within(rows[1])
    expect(change.getByText('Origin change')).toBeInTheDocument()
    expect(change.getByText('AS64500 → AS65021')).toBeInTheDocument()
    expect(change.getByText('Unknown')).toBeInTheDocument()
  })

  test('an anomaly without a route on the map counts as observed', async () => {
    const cold = coldFetch()
    const warm = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) =>
      pathOf(input) === '/v1/bgp/events' ? warm(input, init) : cold(input, init),
    )
    renderApp('/planes/bgp')

    expect(await screen.findByText('Possible hijack')).toBeInTheDocument()
    const stat = screen.getByRole('button', {
      name: 'Open BGP routing: 2, routing anomalies, newest first in the BGP tab',
    })
    expect(stat).toHaveTextContent('observed')
    expect(screen.getByText('No routes on the map yet')).toBeInTheDocument()
  })

  test('a tenant with no routing anomalies is told so', async () => {
    vi.stubGlobal('fetch', coldFetch())
    renderApp('/planes/bgp')

    expect(await screen.findByText('No routing anomalies')).toBeInTheDocument()
    expect(screen.queryByText('Possible hijack')).not.toBeInTheDocument()
  })

  test('renders flow Sankey lanes with a table fallback', async () => {
    renderApp('/planes/flow')

    // A ribbon needs two ends, so it comes with the pairs.
    expect(await screen.findByRole('table', { name: /flow top talkers/i })).toBeInTheDocument()
    expect(screen.queryByRole('img', { name: /flow sankey/i })).not.toBeInTheDocument()
    await userEvent.selectOptions(screen.getByLabelText('Show by'), 'pair')
    expect(
      await screen.findByRole('table', {
        name: /traffic over time for the highest-ranked contributors/i,
      }),
    ).toBeInTheDocument()
    expect(
      await screen.findByRole('img', { name: /flow sankey view with 2 of 2/i }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('region', { name: /scrollable flow sankey visualization/i }),
    ).toHaveAttribute('tabindex', '0')
    expect(screen.getByText(/showing 2 of 2 contributors/i)).toBeInTheDocument()
    const table = screen.getByRole('table', { name: /flow top talkers/i })
    expect(within(table).getByText('10.0.0.10')).toBeInTheDocument()
    expect(within(table).getByText('2 routers')).toBeInTheDocument()
  })

  test('localizes flow observation multiplicity without implying deduplication', async () => {
    const spanish = renderApp('/planes/flow', { locale: 'es' })
    const spanishTable = await screen.findByRole('table', {
      name: 'Principales conversadores de flujo',
    })
    expect(within(spanishTable).getByText('2 routers')).toBeInTheDocument()
    expect(within(spanishTable).getByText('1 router')).toBeInTheDocument()
    expect(within(spanishTable).queryByText(/deduplic/i)).not.toBeInTheDocument()
    const spanishMobile = document.querySelector<HTMLElement>('[data-flow-top-mobile]')
    if (!spanishMobile) throw new Error('missing Spanish mobile Flow top-talkers list')
    expect(spanishMobile).toHaveAttribute('aria-label', 'Principales conversadores de flujo')
    expect(within(spanishMobile).getByText('2 routers')).toBeInTheDocument()
    expect(within(spanishMobile).getByText('1 router')).toBeInTheDocument()
    expect(
      within(spanishTable).getByRole('button', {
        name: 'Mostrar los 2 routers que vieron 10.0.0.10 → checkout',
      }),
    ).toBeInTheDocument()
    spanish.unmount()

    renderApp('/planes/flow', { locale: 'ar' })
    const arabicTable = await screen.findByRole('table', {
      name: 'أعلى متحدثي التدفق',
    })
    expect(within(arabicTable).getByText('2 موجّهات')).toBeInTheDocument()
    expect(within(arabicTable).getByText('موجّه واحد')).toBeInTheDocument()
    const arabicMobile = document.querySelector<HTMLElement>('[data-flow-top-mobile]')
    if (!arabicMobile) throw new Error('missing Arabic mobile Flow top-talkers list')
    expect(arabicMobile).toHaveAttribute('aria-label', 'أعلى متحدثي التدفق')
    expect(within(arabicMobile).getByText('2 موجّهات')).toBeInTheDocument()
    expect(within(arabicMobile).getByText('موجّه واحد')).toBeInTheDocument()
    expect(
      within(arabicTable).getByRole('button', {
        name: 'عرض الموجّهات (2) التي رأت 10.0.0.10 → checkout',
      }),
    ).toBeInTheDocument()
  })

  test('renders missing exporter provenance as unavailable instead of one observer', async () => {
    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      if (pathOf(input) === '/v1/flows/top') {
        return Promise.resolve(
          jsonResponse({
            items: [
              {
                key: '203.0.113.8',
                bytes: 100,
                packets: 1,
                flows: 1,
                exporter_count: 0,
              },
            ],
            series: [],
            effective_limit: 10,
            series_limit: 6,
            window: '1h',
          }),
        )
      }
      return fallback(input, init)
    })

    renderApp('/planes/flow')
    const table = await screen.findByRole('table', { name: /flow top talkers/i })
    expect(within(table).getByText('Exporter identity unavailable')).toBeInTheDocument()
    expect(within(table).queryByText('0 routers')).not.toBeInTheDocument()
    const mobile = document.querySelector<HTMLElement>('[data-flow-top-mobile]')
    if (!mobile) throw new Error('missing mobile Flow top-talkers list')
    expect(within(mobile).getByText('Exporter identity unavailable')).toBeInTheDocument()
    expect(within(mobile).queryByText('0 routers')).not.toBeInTheDocument()
    expect(document.querySelector('[data-flow-exporter-action]')).not.toBeInTheDocument()
  })

  test('pivots observation evidence directly to the existing exporter grouping', async () => {
    const calls: string[] = []
    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(String(input))
      return fallback(input, init)
    })
    const user = userEvent.setup()
    renderApp('/planes/flow')

    const table = await screen.findByRole('table', { name: /flow top talkers/i })
    const inspect = within(table).getByRole('button', {
      name: /the 2 routers that saw 10\.0\.0\.10.*checkout/i,
    })
    inspect.focus()
    expect(inspect).toHaveFocus()
    await user.keyboard('{Enter}')

    expect(screen.getByLabelText('Show by')).toHaveValue('exporter')
    expect(
      await screen.findByRole('button', { name: /remove src filter 10\.0\.0\.10/i }),
    ).toBeInTheDocument()
    await waitFor(() => {
      expect(
        calls.some(
          (call) => call.includes('by=exporter') && call.includes('filter=src%3A10.0.0.10'),
        ),
      ).toBe(true)
    })
    await waitFor(() => {
      const updatedTable = screen.getByRole('table', { name: /flow top talkers/i })
      expect(within(updatedTable).getByText('edge-r1')).toBeInTheDocument()
      expect(within(updatedTable).getByText('edge-r2')).toBeInTheDocument()
      expect(within(updatedTable).queryByText('10.0.0.10')).not.toBeInTheDocument()
      expect(within(updatedTable).queryByText('10.0.0.20')).not.toBeInTheDocument()
    })
    expect(screen.queryByRole('button', { name: /that saw/ })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /clear filters/i }))
    expect(screen.getByLabelText('Show by')).toHaveValue('exporter')
    await waitFor(() => {
      const updatedTable = screen.getByRole('table', { name: /flow top talkers/i })
      expect(within(updatedTable).getByText('edge-r1')).toBeInTheDocument()
      expect(within(updatedTable).getByText('edge-r2')).toBeInTheDocument()
    })

    await user.selectOptions(screen.getByLabelText('Show by'), 'src')
    await waitFor(() => {
      const updatedTable = screen.getByRole('table', { name: /flow top talkers/i })
      expect(within(updatedTable).getByText('10.0.0.10')).toBeInTheDocument()
      expect(within(updatedTable).getByText('10.0.0.20')).toBeInTheDocument()
      expect(within(updatedTable).queryByText('edge-r2')).not.toBeInTheDocument()
    })
  })

  test('fixture Flow responses echo filters and keep exporter totals coherent', async () => {
    const response = await defaultFetch()(
      '/v1/flows/top?by=exporter&window=1h&bucket=3m&limit=8&filter=src%3A10.0.0.10',
    )
    const body = (await response.json()) as {
      items: Array<{
        key: string
        bytes: number
        packets: number
        flows: number
        exporter_count: number
      }>
      series: Array<{ key: string; bytes: number; packets: number; flows: number }>
      filters: Array<{ field: string; value: string }>
      window: string
      bucket: string
    }

    expect(body.filters).toEqual([{ field: 'src', value: '10.0.0.10' }])
    expect(body.window).toBe('1h')
    expect(body.bucket).toBe('3m')
    expect(body.items).toEqual([
      {
        key: 'edge-r1',
        bytes: 314_572_800,
        packets: 70_000,
        flows: 24,
        exporter_count: 1,
      },
      {
        key: 'edge-r2',
        bytes: 209_715_200,
        packets: 50_000,
        flows: 18,
        exporter_count: 1,
      },
    ])
    expect(
      body.series.reduce(
        (totals, row) => ({
          bytes: totals.bytes + row.bytes,
          packets: totals.packets + row.packets,
          flows: totals.flows + row.flows,
        }),
        { bytes: 0, packets: 0, flows: 0 },
      ),
    ).toEqual({ bytes: 524_288_000, packets: 120_000, flows: 42 })

    const cold = await coldFetch()('/v1/flows/top?by=exporter&filter=src%3A10.0.0.10')
    await expect(cold.json()).resolves.toEqual({ items: [] })
  })

  test('uses exact grouping-key filters for fallback AS-name and port contributor pivots', async () => {
    const calls: string[] = []
    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(String(input))
      return fallback(input, init)
    })
    const user = userEvent.setup()
    renderApp('/planes/flow')

    const pivot = async (group: 'as_name' | 'port', exactField: string, value: string) => {
      await user.selectOptions(await screen.findByLabelText('Show by'), group)
      const table = await screen.findByRole('table', { name: /flow top talkers/i })
      await user.click(
        within(table).getByRole('button', {
          name: new RegExp(`the 2 routers that saw ${value}`, 'i'),
        }),
      )

      expect(screen.getByLabelText('Show by')).toHaveValue('exporter')
      expect(
        await screen.findByRole('button', {
          name: new RegExp(`remove ${exactField} filter ${value}`, 'i'),
        }),
      ).toBeInTheDocument()
      await waitFor(() => {
        expect(
          calls.some((call) => {
            const url = new URL(call, 'http://fixture.probectl.test')
            return (
              url.searchParams.get('by') === 'exporter' &&
              url.searchParams.getAll('filter').includes(`${exactField}:${value}`)
            )
          }),
        ).toBe(true)
      })
      expect(
        calls.some((call) => {
          const url = new URL(call, 'http://fixture.probectl.test')
          return (
            url.searchParams.get('by') === 'exporter' &&
            url.searchParams.getAll('filter').includes(`${group}:${value}`)
          )
        }),
      ).toBe(false)
      await user.click(screen.getByRole('button', { name: /clear filters/i }))
    }

    await pivot('as_name', 'group_as_name', 'Acme Payments')
    await pivot('port', 'group_port', '443')
  })

  test('pivots facets and narrows flows with removable filter chips', async () => {
    const calls: string[] = []
    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(String(input))
      return fallback(input, init)
    })
    const user = userEvent.setup()
    renderApp('/planes/flow')

    const table = await screen.findByRole('table', { name: /flow top talkers/i })
    const narrow = within(table).getByRole('button', {
      name: /narrow flows to 10\.0\.0\.10.*checkout/i,
    })
    narrow.focus()
    expect(narrow).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(
      await screen.findByRole('button', { name: /remove src filter 10\.0\.0\.10/i }),
    ).toBeInTheDocument()
    expect(calls.some((call) => call.includes('filter=src%3A10.0.0.10'))).toBe(true)

    await user.selectOptions(screen.getByLabelText('Show by'), 'protocol')
    expect(calls.some((call) => call.includes('by=protocol'))).toBe(true)

    await user.click(screen.getByRole('button', { name: /clear filters/i }))
    expect(screen.queryByRole('button', { name: /remove src filter/i })).not.toBeInTheDocument()
  })

  test('discloses visualization cardinality guardrails', async () => {
    const fallback = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/topology') {
        const ases = Array.from({ length: 20 }, (_, i) => ({
          id: `as:${64500 + i}`,
          kind: 'as',
          label: `AS${64500 + i}`,
        }))
        const prefixes = Array.from({ length: 20 }, (_, i) => ({
          id: `prefix:203.0.${i}.0/24`,
          kind: 'prefix',
          label: `203.0.${i}.0/24`,
        }))
        return Promise.resolve(
          jsonResponse({
            topology_running: true,
            nodes: [...ases, ...prefixes],
            edges: ases.map((asNode, i) => ({
              from: asNode.id,
              to: prefixes[i].id,
              kind: 'routing',
            })),
            coverage: { path_edges: 0, flow_edges: 0, routing_edges: 20, device_edges: 0 },
          }),
        )
      }
      if (path === '/v1/flows/top') {
        return Promise.resolve(
          jsonResponse({
            items: Array.from({ length: 12 }, (_, i) => ({
              key: `10.0.0.${i + 1}`,
              detail: `service-${i + 1}`,
              bytes: 100_000 * (12 - i),
              packets: 10_000 - i,
              flows: 20 - i,
            })),
            effective_limit: 12,
            window: '1h',
          }),
        )
      }
      return fallback(input, init)
    })

    renderApp('/planes/bgp')

    expect(await screen.findByText(/showing 16 of 20 routing relationships/i)).toBeInTheDocument()
    expect(screen.getByRole('table', { name: /bgp routing edges/i })).toBeInTheDocument()

    await userEvent.click(screen.getByRole('tab', { name: 'Flow' }))
    await userEvent.selectOptions(await screen.findByLabelText('Show by'), 'pair')
    expect(await screen.findByText(/showing 8 of 12 contributors/i)).toBeInTheDocument()
    expect(screen.getByRole('table', { name: /flow top talkers/i })).toBeInTheDocument()
  })
})
