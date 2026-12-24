// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi, beforeEach } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { jsonResponse } from './fetchStub'
import type { AuditEvent } from '../api/audit'

const auditEvents: (AuditEvent & { target: string })[] = [
  {
    seq: 1,
    actor: 'alice@example.com',
    action: 'alert.create',
    target: 'alert/api',
    data: { name: 'api latency' },
    hash: 'aaaabbbbcccc1111',
    created_at: '2026-06-30T10:00:00Z',
  },
  {
    seq: 2,
    actor: 'bob@example.com',
    action: 'test.delete',
    target: 'test/db',
    data: {},
    hash: 'ddddeeeeffff2222',
    created_at: '2026-06-30T10:01:00Z',
  },
  {
    seq: 3,
    actor: 'alice@example.com',
    action: 'security.key_rotate',
    target: 'tenant/current',
    data: { key: 'managed' },
    hash: '1111222233334444',
    created_at: '2026-06-30T10:02:00Z',
  },
  {
    seq: 4,
    actor: 'bob@example.com',
    action: 'incident.resolve',
    target: 'incident/42',
    data: {},
    hash: '5555666677778888',
    created_at: '2026-06-30T10:03:00Z',
  },
  {
    seq: 5,
    actor: 'alice@example.com',
    action: 'test.create.extra',
    target: 'test/lookalike',
    data: {},
    hash: '9999aaaabbbbcccc',
    created_at: '2026-06-30T10:04:00Z',
  },
  {
    seq: 6,
    actor: 'alice@example.com',
    action: 'test.update',
    target: '[erased-subject]',
    data: { _probectl_privacy: ['subject-erased'] },
    hash: 'ddddeeeeffff3333',
    created_at: '2026-06-30T10:05:00Z',
  },
  {
    seq: 7,
    actor: 'alice@example.com',
    action: 'incident.share_create',
    target: 'share/7',
    data: {},
    hash: '1111222233335555',
    created_at: '2026-06-30T10:06:00Z',
  },
]

function urlOf(input: RequestInfo | URL): URL {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
  return new URL(raw, 'http://probectl.test')
}

/** Answers as the server does: newest first before a record, with the filters and the page size. */
function trail(events: typeof auditEvents, url: URL): Response {
  const of = (name: string) => url.searchParams.get(name)?.toLowerCase() ?? ''
  const before = Number(of('before')) || Infinity
  expect(of('order')).toBe('desc')
  const items = events
    .filter(
      (ev) =>
        ev.seq < before &&
        ev.actor.toLowerCase().includes(of('actor')) &&
        ev.action.toLowerCase().includes(of('action')) &&
        ev.target.toLowerCase().includes(of('target')) &&
        !(of('reads') === 'false' && ev.action.startsWith('access.read.')),
    )
    .sort((a, b) => b.seq - a.seq)
    .slice(0, Number(of('limit')))
  return jsonResponse({ items, next: items.at(-1)?.seq ?? 0 })
}

describe('native audit route', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  test('an ID shows what it is called now to those who may read that', async () => {
    const event = (seq: number, action: string, target: string) => ({
      ...auditEvents[0],
      seq,
      action,
      target,
      data: {},
    })
    const events = [
      { ...event(1, 'auth.login', 'u-1'), data: { subject: 'CiQ4ZjJhMjk', mfa: true } },
      event(2, 'test.update', 't-1'),
      event(3, 'agent.update', 'a-1'),
      event(4, 'alert.update', 'r-1'),
      event(5, 'test.delete', 't-gone'),
    ]
    vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
      const url = urlOf(input)
      if (url.pathname === '/v1/audit') return trail(events, url)
      if (url.pathname === '/v1/tests')
        return jsonResponse({ items: [{ id: 't-1', name: 'Shop checkout' }] })
      if (url.pathname === '/v1/agents')
        return jsonResponse({ items: [{ id: 'a-1', name: 'branch', hostname: 'b1' }] })
      if (url.pathname === '/v1/alerts')
        return jsonResponse({ items: [{ id: 'r-1', name: 'Shop is slow' }] })
      return jsonResponse({ error: { code: 'not_found', message: 'unstubbed' } }, 404)
    })
    renderApp('/audit', {
      me: { permissions: ['audit.read', 'test.read', 'agent.read', 'alert.read'] },
    })
    const table = within(await screen.findByRole('table', { name: 'Audit records' }))
    for (const [name, id] of [
      ['Shop checkout', 't-1'],
      ['branch', 'a-1'],
      ['Shop is slow', 'r-1'],
    ]) {
      const cell = (await table.findByText(name)).closest('td')
      expect(cell).toHaveTextContent(id)
    }
    // Whoever signed in is the target of that record, under an ID.
    expect(table.getByText('u-1').closest('td')).toHaveTextContent('alice@example.com')
    expect(table.getByText('mfa: true')).toBeInTheDocument()
    expect(table.queryByText(/CiQ4ZjJhMjk/)).toBeNull()
    expect(table.getByText('t-gone').closest('td')?.textContent).toMatch(/^t-gone/)
    expect(table.getByRole('link', { name: 'Open test Shop checkout' })).toBeInTheDocument()
  })

  test('/audit shows the newest changes first, filters, verifies and exports them', async () => {
    const requests: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = urlOf(input)
        requests.push(`${url.pathname}${url.search}`)
        if (url.pathname === '/branding') return jsonResponse({ product_name: 'probectl' })
        if (url.pathname === '/v1/audit/verify') return jsonResponse({ ok: true })
        if (url.pathname === '/v1/audit') return trail(auditEvents, url)
        return jsonResponse(
          { error: { code: 'not_found', message: `unstubbed ${url.pathname}` } },
          404,
        )
      }),
    )

    renderApp('/audit', { me: { permissions: ['audit.read'] } })

    expect(
      await screen.findByRole('status', { name: 'Authority posture: Auditor read-only' }),
    ).toBeDefined()
    await waitFor(() =>
      expect(screen.getAllByText('Auditor read-only').length).toBeGreaterThanOrEqual(2),
    )
    const table = await screen.findByRole('table', { name: 'Audit records' })
    expect(within(table).getAllByText('alice@example.com').length).toBeGreaterThan(0)
    expect(within(table).getByText('alert.create')).toBeDefined()
    const actions = within(table)
      .getAllByRole('row')
      .slice(1)
      .map((row) => row.querySelector('code')?.textContent)
    expect(actions[0]).toBe('incident.share_create')
    expect(actions.at(-1)).toBe('alert.create')
    expect(within(table).getByText('name: api latency')).toBeDefined()
    expect(
      within(table).getByRole('link', { name: 'Open test test/db' }).getAttribute('href'),
    ).toBe('/targets?test_id=test%2Fdb#tests')
    expect(
      within(table).getByRole('link', { name: 'Open incident incident/42' }).getAttribute('href'),
    ).toBe('/incidents?incident=incident%2F42')
    expect(
      requests.some(
        (request) => request.startsWith('/v1/tests') || request.startsWith('/v1/incidents'),
      ),
    ).toBe(false)
    for (const inertTarget of [
      'alert/api',
      'tenant/current',
      'test/lookalike',
      '[erased-subject]',
      'share/7',
    ]) {
      const targetCell = within(table).getByText(inertTarget).closest('td')
      expect(targetCell).not.toBeNull()
      expect(within(targetCell as HTMLElement).queryByRole('link')).toBeNull()
    }

    await userEvent.type(screen.getByLabelText('Who'), 'alice')
    await userEvent.type(screen.getByLabelText('Action'), 'alert')
    await userEvent.type(screen.getByLabelText('Target'), 'api')
    await userEvent.click(screen.getByRole('button', { name: 'Search' }))

    await waitFor(() =>
      expect(requests.some((r) => r.includes('/v1/audit?') && r.includes('actor=alice'))).toBe(
        true,
      ),
    )
    expect(requests.some((r) => r.includes('action=alert') && r.includes('target=api'))).toBe(true)
    expect(
      within(screen.getByRole('table', { name: 'Audit records' })).queryByText('bob@example.com'),
    ).toBeNull()

    const exportLink = screen.getByRole('link', { name: 'Export JSON' })
    expect(exportLink.getAttribute('href')).toContain('/v1/audit')
    expect(exportLink.getAttribute('href')).toContain('actor=alice')
    expect(
      new URL(exportLink.getAttribute('href')!, 'http://probectl.test').searchParams.get('export'),
    ).toBe('true')
    expect(requests.every((request) => !request.includes('export=true'))).toBe(true)

    await userEvent.click(screen.getByRole('button', { name: 'Check for tampering' }))
    expect((await screen.findAllByText('Nothing changed or missing')).length).toBeGreaterThan(0)
    expect(screen.getByRole('button', { name: 'Older' })).toBeDisabled()
  })

  test('/audit pages back, shows page views only when asked, and opens a record in full', async () => {
    const many = Array.from({ length: 160 }, (_, i) => ({
      seq: i + 1,
      actor: 'alice@example.com',
      action: i % 2 ? 'access.read.tests' : 'test.create',
      target: `t-${i + 1}`,
      data: { name: `probe ${i + 1}`, type: 'http', site: 'hq', interval: 60, ip: '192.0.2.7' },
      hash: `hash-${i + 1}`,
      prev_hash: `hash-${i}`,
      created_at: '2026-06-30T10:00:00Z',
    }))
    const requests: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = urlOf(input)
        requests.push(`${url.pathname}${url.search}`)
        if (url.pathname === '/branding') return jsonResponse({ product_name: 'probectl' })
        if (url.pathname === '/v1/audit') return trail(many, url)
        return jsonResponse({ error: { code: 'not_found', message: 'unstubbed' } }, 404)
      }),
    )
    renderApp('/audit', { me: { permissions: ['audit.read'] } })

    const table = await screen.findByRole('table', { name: 'Audit records' })
    expect(within(table).getByText('t-159')).toBeDefined()
    expect(within(table).queryByText('access.read.tests')).toBeNull()
    // The row says the first three facts and that there is another; the address is in the details.
    expect(
      within(table).getByText('name: probe 159 · type: http · site: hq · 1 more'),
    ).toBeDefined()

    await userEvent.click(screen.getByRole('button', { name: 'Details of record 159' }))
    const record = await screen.findByRole('dialog', { name: 'test.create' })
    for (const text of ['Record 159', 'probe 159', '60', '192.0.2.7', 'hash-159', 'hash-158'])
      expect(within(record).getByText(text)).toBeDefined()
    await userEvent.click(within(record).getByRole('button', { name: 'Close details' }))

    // 80 changes fit one page of 100, so there is nothing older until fewer rows are asked for.
    expect(screen.getByRole('button', { name: 'Older' })).toBeDisabled()
    await userEvent.click(screen.getByLabelText('Also show who only looked at something'))
    expect(await screen.findByText('t-160')).toBeDefined()
    await userEvent.click(screen.getByRole('button', { name: 'Older' }))
    await waitFor(() => expect(requests.at(-1)).toContain('before=61'))
    expect(await screen.findByText('t-1')).toBeDefined()
    const exported = new URL(
      screen.getByRole('link', { name: 'Export JSON' }).getAttribute('href')!,
      'http://probectl.test',
    ).searchParams
    expect([exported.get('before'), exported.get('reads'), exported.get('export')]).toEqual([
      '61',
      null,
      'true',
    ])
    expect(requests.every((request) => !request.includes('export=true'))).toBe(true)
    await userEvent.click(screen.getByRole('button', { name: 'Newest' }))
    expect(await screen.findByText('t-160')).toBeDefined()
  })

  test.each([
    {
      locale: 'es',
      open: 'Abrir',
      testLabel: 'Abrir prueba test/db',
      incidentLabel: 'Abrir incidente incident/42',
    },
    {
      locale: 'ar',
      open: 'فتح',
      testLabel: 'فتح الاختبار test/db',
      incidentLabel: 'فتح الحادث incident/42',
    },
  ])(
    'localizes safe pivot text and accessible names for $locale without changing destinations',
    async ({ locale, open, testLabel, incidentLabel }) => {
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL) => {
          const url = urlOf(input)
          if (url.pathname === '/branding') return jsonResponse({ product_name: 'probectl' })
          if (url.pathname === '/v1/audit')
            return jsonResponse({ items: auditEvents, next: auditEvents.at(-1)?.seq ?? 0 })
          return jsonResponse(
            { error: { code: 'not_found', message: `unstubbed ${url.pathname}` } },
            404,
          )
        }),
      )

      renderApp('/audit', { locale, me: { permissions: ['audit.read'] } })

      const table = await screen.findByRole('table')
      const testLink = within(table).getByRole('link', { name: testLabel })
      const incidentLink = within(table).getByRole('link', { name: incidentLabel })
      expect(testLink).toHaveTextContent(open)
      expect(testLink.getAttribute('href')).toBe('/targets?test_id=test%2Fdb#tests')
      expect(incidentLink).toHaveTextContent(open)
      expect(incidentLink.getAttribute('href')).toBe('/incidents?incident=incident%2F42')
    },
  )
})
