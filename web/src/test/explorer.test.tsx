// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useNavigate } from 'react-router-dom'
import { Providers } from '../App'
import { AppRoutes } from '../routes/AppRoutes'
import { catchDownloads, readBlob } from './downloads'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf, sampleExplorerTemplates } from './fetchStub'

describe('structured and natural-language Explorer', () => {
  test('synchronizes the grammar and returns exact rows, suggestions, saved views, and safe pivots', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    const requests: { path: string; method: string; body?: unknown }[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        requests.push({ path, method, body: init?.body })
        if (path === '/v1/inventory/views' && method === 'GET') return jsonResponse({ items: [] })
        if (path === '/v1/inventory/views' && method === 'POST') {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>
          return jsonResponse(
            {
              id: 'view-explorer',
              tenant_id: 'current',
              owner_id: 'operator',
              ...body,
              created_at: '2026-07-14T12:00:00Z',
              updated_at: '2026-07-14T12:00:00Z',
            },
            201,
          )
        }
        return base(input, init)
      }),
    )

    renderApp('/explore?template=service-dependencies', {
      me: { permissions: ['agent.write'] },
    })
    expect(await screen.findByRole('heading', { name: 'Explorer' })).toBeInTheDocument()
    const workspace = screen.getByRole('heading', { name: 'Query builder' }).closest('section')
    const recipes = screen.getByRole('group', { name: 'Canonical Explorer questions' })
    const builder = document.querySelector<HTMLElement>('[data-explorer-builder]')
    if (!workspace || !builder) throw new Error('missing Explorer workspace markers')
    expect(workspace).toContainElement(recipes)
    expect(workspace).toContainElement(builder)
    expect(recipes.compareDocumentPosition(builder) & Node.DOCUMENT_POSITION_FOLLOWING).not.toBe(0)
    for (const template of sampleExplorerTemplates) {
      expect(
        within(recipes).getByRole('button', { name: String(template.question) }),
      ).toBeInTheDocument()
    }
    expect(screen.getByLabelText('Ask in natural language')).toHaveValue(
      'Show service dependencies',
    )
    expect(screen.getByLabelText('Source / plane')).toHaveValue('topology')
    expect(screen.getByLabelText('Dimensions')).toHaveValue('from, to, kind')
    expect(screen.getByLabelText('Group by')).toHaveValue('kind')
    expect(screen.getByLabelText('Measures')).toHaveValue('edges')
    expect(screen.getByLabelText('Visualization')).toHaveValue('topology')
    expect(screen.getByLabelText('Readable query preview')).toHaveTextContent(
      /FROM topology.*GROUP BY kind.*MEASURE edges.*VIEW topology/,
    )

    await user.click(screen.getByRole('button', { name: 'Run query' }))
    const table = await screen.findByRole('table', { name: 'Explorer exact-value results' })
    expect(within(table).getByText('from-value')).toBeInTheDocument()
    expect(within(table).getByText('to-value')).toBeInTheDocument()
    expect(within(table).getByText('kind-value')).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'The 1 highest by edges' })).toBeInTheDocument()
    expect(document.querySelector('datalist option[value="from-value"]')).not.toBeNull()
    const execution = screen.getByText('Query execution receipt')
    expect(execution).toBeInTheDocument()
    await user.click(execution)
    expect(screen.getByText('Authenticated tenant enforced')).toBeInTheDocument()
    expect(
      screen.getByText(/1 returned \/ 100 maximum from 1 authorized source rows/),
    ).toBeInTheDocument()
    expect(screen.getByText(/never contains SQL/i)).toBeInTheDocument()

    const stable = screen.getByRole('link', { name: 'Stable view link' }).getAttribute('href') ?? ''
    const pivot = screen.getByRole('link', { name: 'Open evidence' }).getAttribute('href') ?? ''
    expect(stable).toMatch(/^\/explore\?template=service-dependencies/)
    expect(stable).toContain('run=1')
    expect(pivot).toMatch(/^\/topology\?ctx_v=1/)
    expect(decodeURIComponent(pivot)).toContain('run=1')
    expect(`${stable}${pivot}`).not.toMatch(/tenant|secret|token/i)

    await user.type(screen.getByLabelText('View name'), 'Service graph')
    await user.click(screen.getByRole('button', { name: 'Save view' }))
    await waitFor(() =>
      expect(
        requests.some(({ path, method, body }) => {
          if (path !== '/v1/inventory/views' || method !== 'POST') return false
          const value = JSON.parse(String(body)) as { surface: string; tenant_id?: string }
          return value.surface === 'explorer' && value.tenant_id === undefined
        }),
      ).toBe(true),
    )

    await user.clear(screen.getByLabelText('Dimensions'))
    await user.type(screen.getByLabelText('Dimensions'), 'from, to')
    expect(screen.getByLabelText('Ask in natural language')).toHaveValue(
      'Show edges by kind from topology',
    )
  })

  test.each([false, true])(
    'saves and restores comparison grammar (custom=%s) within store limits',
    async (custom) => {
      const user = userEvent.setup()
      const base = defaultFetch()
      const views: { id: string; name: string; filters: Record<string, string> }[] = []
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
          if (pathOf(input) === '/v1/inventory/views') {
            if (init?.method === 'POST') {
              const body = JSON.parse(String(init.body))
              if (Object.keys(body.filters).length > 12)
                return jsonResponse(
                  {
                    error: {
                      code: 'validation',
                      message: 'inventory saved view: too many filters',
                    },
                  },
                  422,
                )
              const view = { id: 'saved-comparison', ...body }
              views.push(view)
              return jsonResponse(view, 201)
            }
            return jsonResponse({ items: views })
          }
          return base(input, init)
        }),
      )
      renderApp(
        '/explore?template=service-dependencies&from=2026-07-14T11:00:00Z&to=2026-07-14T12:00:00Z&filter=from:as:10967&compare=1&previous_from=2026-07-14T10:00:00Z&previous_to=2026-07-14T11:00:00Z',
        { me: { permissions: ['agent.write'] } },
      )
      await screen.findByRole('heading', { name: 'Explorer' })
      if (custom) {
        await user.selectOptions(screen.getByLabelText('Source / plane'), 'changes')
        for (const [label, value] of [
          ['Dimensions', 'source, target'],
          ['Group by', 'source'],
          ['Measures', 'events'],
        ]) {
          await user.clear(screen.getByLabelText(label))
          await user.paste(value)
        }
        await user.selectOptions(screen.getByLabelText('Visualization'), 'table')
        await user.selectOptions(screen.getByLabelText('Filter dimension'), 'source')
        await user.clear(screen.getByLabelText('Filter exact value'))
        await user.type(screen.getByLabelText('Filter exact value'), 'qa-deploy')
      }
      const before = Object.fromEntries(
        [
          'Source / plane',
          'Dimensions',
          'Group by',
          'Measures',
          'Visualization',
          'From',
          'To',
          'Previous from',
          'Previous to',
          'Filter dimension',
          'Filter exact value',
        ].map((label) => [label, screen.getByLabelText<HTMLInputElement>(label).value]),
      )
      await user.type(screen.getByLabelText('View name'), 'Historical comparison')
      await user.click(screen.getByRole('button', { name: 'Save view' }))
      await waitFor(() => expect(views).toHaveLength(1))
      expect(Object.keys(views[0].filters).length).toBeLessThanOrEqual(12)
      await user.click(screen.getByRole('button', { name: 'Show top talkers by site' }))
      await user.click(screen.getByRole('checkbox', { name: 'Compare with another period' }))
      await user.selectOptions(screen.getByLabelText('Saved views'), 'saved-comparison')
      expect(screen.getByRole('checkbox', { name: 'Compare with another period' })).toBeChecked()
      for (const [label, value] of Object.entries(before))
        expect(screen.getByLabelText(label)).toHaveValue(value)
    },
  )

  test.each([
    ['Dimensions', 'dimensions', 'site, interface'],
    ['Group by', 'groupings', 'site, interface'],
    ['Measures', 'measures', 'bps, pps'],
  ])(
    'keeps separators while typing %s and submits normalized grammar',
    async (label, key, value) => {
      const user = userEvent.setup()
      const base = defaultFetch()
      const queries: Record<string, unknown>[] = []
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
          if (pathOf(input) === '/v1/explorer/query' && init?.method === 'POST')
            queries.push(JSON.parse(String(init.body)))
          return base(input, init)
        }),
      )
      renderApp('/explore')
      await screen.findByRole('heading', { name: 'Explorer' })
      const field = screen.getByLabelText(label)
      await user.clear(field)
      await user.type(field, value)
      expect(field).toHaveValue(value)
      await user.click(screen.getByRole('button', { name: 'Run query' }))
      await waitFor(() => expect(queries).toHaveLength(1))
      expect(queries[0][key]).toEqual(value.split(', '))
      await user.click(screen.getByRole('button', { name: 'Show service dependencies' }))
      expect(field).toHaveValue(
        label === 'Dimensions' ? 'from, to, kind' : label === 'Group by' ? 'kind' : 'edges',
      )
    },
  )

  test('re-executes an explicit stable query after history or evidence return', async () => {
    const base = defaultFetch()
    const requests: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/explorer/query' && init?.method === 'POST')
          requests.push(JSON.parse(String(init.body)))
        return base(input, init)
      }),
    )

    renderApp(
      '/explore?template=service-dependencies&from=2026-07-14T11%3A00%3A00.000Z&to=2026-07-14T12%3A00%3A00.000Z&filter=from%3Afrom-value&run=1',
    )

    const table = await screen.findByRole('table', { name: 'Explorer exact-value results' })
    expect(within(table).getByText('from-value')).toBeInTheDocument()
    expect(screen.getByLabelText('Filter exact value')).toHaveValue('from-value')
    expect(requests).toHaveLength(1)
    expect(requests[0]).toMatchObject({ filters: { from: 'from-value' } })
  })

  test.each([false, true])(
    'stable execution accepts auth context and reordered legacy URL fields (comparison=%s)',
    async (comparison) => {
      const base = defaultFetch()
      const requests: Record<string, unknown>[] = []
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
          if (
            pathOf(input) === (comparison ? '/v1/explorer/compare' : '/v1/explorer/query') &&
            init?.method === 'POST'
          )
            requests.push(JSON.parse(String(init.body)))
          return base(input, init)
        }),
      )
      renderApp(
        '/explore?run=1&login_tenant=auth-context&to=2026-07-14T12:00:00Z&template=service-dependencies&from=2026-07-14T11:00:00Z' +
          (comparison
            ? '&compare=1&previous_from=2026-07-14T10:00:00Z&previous_to=2026-07-14T11:00:00Z'
            : ''),
      )
      await waitFor(() => expect(requests).toHaveLength(1))
      expect(comparison ? requests[0].query : requests[0]).toMatchObject({
        source: 'topology',
        from: '2026-07-14T11:00:00.000Z',
      })
      expect(
        screen.getByRole('link', { name: 'Stable view link' }).getAttribute('href'),
      ).not.toContain('login_tenant')
    },
  )

  test('custom stable links preserve grammar and re-execute on reopen', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    const requests: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/explorer/query' && init?.method === 'POST')
          requests.push(JSON.parse(String(init.body)))
        return base(input, init)
      }),
    )
    const page = renderApp(
      '/explore?template=service-dependencies&from=2026-07-14T11:00:00Z&to=2026-07-14T12:00:00Z&filter=from:as:10967',
    )
    await screen.findByRole('heading', { name: 'Explorer' })
    await user.clear(screen.getByLabelText('Group by'))
    await user.type(screen.getByLabelText('Group by'), 'from')
    await user.selectOptions(screen.getByLabelText('Visualization'), 'table')
    const href = screen.getByRole('link', { name: 'Stable view link' }).getAttribute('href') ?? ''
    expect(new URL(href, 'https://example.test').searchParams.get('source')).toBe('topology')
    page.unmount()
    renderApp(href + '&login_tenant=auth-context')
    await waitFor(() => expect(requests).toHaveLength(1))
    expect(requests[0]).toMatchObject({
      source: 'topology',
      dimensions: ['from', 'to', 'kind'],
      groupings: ['from'],
      measures: ['edges'],
      visualization: 'table',
      filters: { from: 'as:10967' },
    })
    expect(screen.getByLabelText('Group by')).toHaveValue('from')
    expect(screen.getByLabelText('Source / plane')).toHaveValue('topology')
  })

  test('history navigation restores and executes each URL rather than the current draft', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    const requests: { filters: Record<string, string> }[] = []
    const path = (value: string) =>
      '/explore?template=service-dependencies&from=2026-07-14T11:00:00.000Z&to=2026-07-14T12:00:00.000Z&filter=from:' +
      value +
      '&run=1'
    let historyNavigate: ReturnType<typeof useNavigate>
    function HistoryControls() {
      const navigate = useNavigate()
      historyNavigate = navigate
      return (
        <>
          <button onClick={() => void navigate(path('second'))}>Second link</button>
          <button onClick={() => void navigate(-1)}>History back</button>
          <button onClick={() => void navigate(1)}>History forward</button>
        </>
      )
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/me')
          return jsonResponse({
            tenant_id: 'current',
            user_id: 'operator',
            email: 'operator@example.test',
            permissions: [],
            mfa_satisfied: true,
          })
        if (pathOf(input) === '/v1/explorer/query' && init?.method === 'POST')
          requests.push(JSON.parse(String(init.body)))
        return base(input, init)
      }),
    )
    render(
      <Providers>
        <MemoryRouter initialEntries={[path('first')]}>
          <HistoryControls />
          <AppRoutes />
        </MemoryRouter>
      </Providers>,
    )
    await waitFor(() => expect(requests).toHaveLength(1))
    await user.clear(screen.getByLabelText('Filter exact value'))
    await user.type(screen.getByLabelText('Filter exact value'), 'unsent-draft')
    expect(requests).toHaveLength(1)
    for (const [button, count, value] of [
      ['Second link', 2, 'second'],
      ['History back', 3, 'first'],
      ['History forward', 4, 'second'],
    ] as const) {
      await user.click(screen.getByRole('button', { name: button }))
      await waitFor(() => expect(requests).toHaveLength(count))
      expect(screen.getByLabelText('Filter exact value')).toHaveValue(value)
      expect(requests[count - 1].filters).toEqual({ from: value })
    }
    // Browser history can move while a grammar field still owns focus.
    await user.clear(screen.getByLabelText('Group by'))
    await user.type(screen.getByLabelText('Group by'), 'unsent-draft,')
    await act(async () => {
      await historyNavigate(-1)
    })
    await waitFor(() => expect(requests).toHaveLength(5))
    expect(screen.getByLabelText('Group by')).toHaveValue('kind')
    expect(screen.getByLabelText('Filter exact value')).toHaveValue('first')
    await act(async () => {
      await historyNavigate(1)
    })
    await waitFor(() => expect(requests).toHaveLength(6))
    expect(screen.getByLabelText('Group by')).toHaveValue('kind')
    expect(screen.getByLabelText('Filter exact value')).toHaveValue('second')
  })

  test('compares two explicit windows with stable links and honest delta states', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    const requests: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/explorer/compare' && init?.method === 'POST')
          requests.push(JSON.parse(String(init.body)))
        return base(input, init)
      }),
    )

    renderApp(
      '/explore?template=service-dependencies&from=2026-07-14T11%3A00%3A00Z&to=2026-07-14T12%3A00%3A00Z',
    )
    expect(await screen.findByRole('heading', { name: 'Explorer' })).toBeInTheDocument()
    const compare = screen.getByRole('checkbox', { name: 'Compare with another period' })
    expect(compare).toBeEnabled()
    await user.click(compare)
    expect(screen.getByLabelText('Previous from')).toBeInTheDocument()
    expect(screen.getByLabelText('Previous to')).toBeInTheDocument()
    expect(screen.getByLabelText('Readable query preview')).toHaveTextContent(
      /Current query preview.*Previous query preview/,
    )

    const stable = screen.getByRole('link', { name: 'Stable view link' })
    expect(stable.getAttribute('href')).toMatch(/compare=1&previous_from=.*&previous_to=/)
    await user.click(screen.getByRole('button', { name: 'Compare periods' }))
    const table = await screen.findByRole('table', {
      name: 'Explorer period comparison results',
    })
    expect(within(table).getByText('kind-value')).toBeInTheDocument()
    expect(within(table).getByText('edges')).toBeInTheDocument()
    expect(within(table).getByText('100%')).toBeInTheDocument()
    expect(screen.getByText('explorer-comparison/v1')).toBeInTheDocument()
    const execution = screen.getByText('Comparison execution receipt')
    await user.click(execution)
    expect(screen.getAllByText('Authenticated tenant enforced')).toHaveLength(2)
    expect(screen.getByText(/1 aligned rows \/ 100 maximum/)).toBeInTheDocument()
    expect(screen.getByText(/explorer-comparison-execution\/v1/)).toBeInTheDocument()
    expect(
      screen.getByRole('img', {
        name: /Current and previous values for 1 aligned Explorer measure/,
      }),
    ).toBeInTheDocument()

    const files = catchDownloads()
    await user.click(screen.getByRole('button', { name: 'Download a spreadsheet' }))
    expect((await readBlob(files[0].blob)).split('\r\n')[0]).toMatch(
      /measure,current_value,previous_value,delta,percent_change,state$/,
    )
    vi.restoreAllMocks()

    expect(requests).toHaveLength(1)
    const request = requests[0] as {
      query: { tenant_id?: string; from: string; to: string }
      previous_from: string
      previous_to: string
      tenant_id?: string
    }
    expect(request.tenant_id).toBeUndefined()
    expect(request.query.tenant_id).toBeUndefined()
    expect(request.query.from).toBe('2026-07-14T11:00:00.000Z')
    expect(request.query.to).toBe('2026-07-14T12:00:00.000Z')
    expect(request.previous_from).toBe('2026-07-14T10:00:00.000Z')
    expect(request.previous_to).toBe('2026-07-14T11:00:00.000Z')

    await user.selectOptions(screen.getByLabelText('Source / plane'), 'path')
    expect(compare).not.toBeChecked()
    expect(compare).toBeDisabled()
    expect(screen.getByText(/current snapshot/i)).toBeInTheDocument()
  })

  test('keeps empty, partial, and failed comparisons explicit', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    let attempts = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) !== '/v1/explorer/compare') return base(input, init)
        attempts++
        if (attempts > 1)
          return jsonResponse(
            { error: { code: 'unavailable', message: 'previous window unavailable' } },
            503,
          )
        const request = JSON.parse(String(init?.body)) as {
          query: Record<string, unknown>
          previous_from: string
          previous_to: string
        }
        return jsonResponse({
          contract_version: 'explorer-comparison/v1',
          current: request.query,
          previous: {
            ...request.query,
            from: request.previous_from,
            to: request.previous_to,
          },
          current_preview: 'current empty window',
          previous_preview: 'previous empty window',
          groupings: ['kind'],
          rows: [],
          suggestions: {},
          evidence_path: '/topology',
          state: 'empty',
          current_truncated: true,
          previous_truncated: false,
          rows_truncated: false,
          execution: {
            contract_version: 'explorer-comparison-execution/v1',
            tenant_scoped: true,
            current: {
              contract_version: 'explorer-execution/v1',
              recipe: 'service-dependencies',
              source: 'topology',
              tenant_scoped: true,
              bounds: {
                from: String(request.query.from),
                to: String(request.query.to),
                row_limit: 100,
              },
              projection: {
                dimensions: ['from', 'to', 'kind'],
                groupings: ['kind'],
                measures: ['edges'],
              },
              filter_keys: [],
              source_rows: 0,
              returned_rows: 0,
              truncated: true,
              truncation_reason: 'row_limit',
              timings: { source_ms: 1, shaping_ms: 0, total_ms: 1 },
            },
            previous: {
              contract_version: 'explorer-execution/v1',
              recipe: 'service-dependencies',
              source: 'topology',
              tenant_scoped: true,
              bounds: { from: request.previous_from, to: request.previous_to, row_limit: 100 },
              projection: {
                dimensions: ['from', 'to', 'kind'],
                groupings: ['kind'],
                measures: ['edges'],
              },
              filter_keys: [],
              source_rows: 0,
              returned_rows: 0,
              truncated: false,
              truncation_reason: 'none',
              timings: { source_ms: 1, shaping_ms: 0, total_ms: 1 },
            },
            alignment: {
              row_limit: 100,
              returned_rows: 0,
              truncated: false,
              truncation_reason: 'none',
              elapsed_ms: 0,
            },
            total_ms: 2,
          },
        })
      }),
    )

    renderApp('/explore?template=service-dependencies')
    expect(await screen.findByRole('heading', { name: 'Explorer' })).toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: 'Compare with another period' }))
    await user.click(screen.getByRole('button', { name: 'Compare periods' }))
    expect(await screen.findByText(/Neither window has authorized rows/i)).toBeInTheDocument()
    expect(screen.getByText(/comparison is partial/i)).toBeInTheDocument()
    expect(screen.getByText('Comparison execution receipt')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Compare periods' }))
    expect(
      await screen.findByText(/comparison failed inside the authorized tenant scope/i),
    ).toBeInTheDocument()
  })

  test('ranks sites with their rates, and a saved view shows the latest again', async () => {
    const base = defaultFetch()
    const asked: { from: string; to: string }[] = []
    let views: Record<string, unknown>[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        if (path === '/v1/inventory/views') {
          if (init?.method !== 'POST') return jsonResponse({ items: views })
          views = [{ ...(JSON.parse(String(init.body)) as object), id: 'v1' }]
          return jsonResponse(views[0], 201)
        }
        if (path !== '/v1/explorer/query') return base(input, init)
        const query = JSON.parse(String(init?.body)) as { from: string; to: string }
        asked.push(query)
        const answer = (await (await base(input, init)).json()) as Record<string, unknown>
        return jsonResponse({
          ...answer,
          columns: [
            { key: 'site', label: 'Site' },
            { key: 'bps', label: 'BPS', numeric: true },
          ],
          rows: [
            { site: 'Branch', bps: 217_000 },
            { site: 'HQ', bps: 6_432_000 },
          ],
        })
      }),
    )
    const user = userEvent.setup()
    renderApp('/explore', { me: { permissions: ['agent.write'] } })
    await user.click(await screen.findByRole('button', { name: 'Show top talkers by site' }))
    await user.selectOptions(screen.getByLabelText('Time'), '6h')
    // A time that moves needs no dates; choosing them brings the fields.
    expect(screen.queryByLabelText('From')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Run query' }))

    const bars = await screen.findByRole('list', { name: 'The 2 highest by Rate' })
    expect(
      within(bars)
        .getAllByRole('listitem')
        .map((bar) => bar.textContent),
    ).toEqual(['HQ6.4 Mbps', 'Branch217 Kbps'])
    const table = screen.getByRole('table', { name: 'Explorer exact-value results' })
    expect(within(table).getByRole('columnheader', { name: 'Rate' })).toBeInTheDocument()
    expect(within(table).getByText('6.4 Mbps')).toHaveAttribute('title', '6432000')
    // What one sees can go into a spreadsheet, with the exact values.
    const files = catchDownloads()
    await user.click(screen.getByRole('button', { name: 'Download a spreadsheet' }))
    expect(files[0].name).toMatch(/^explorer-flow-.*\.csv$/)
    expect(await readBlob(files[0].blob)).toBe('site,bps\r\nBranch,217000\r\nHQ,6432000\r\n')
    vi.restoreAllMocks()
    const hours = (at: { from: string; to: string }) =>
      (Date.parse(at.to) - Date.parse(at.from)) / 3_600_000
    expect(hours(asked[0])).toBe(6)

    await user.type(screen.getByLabelText('View name'), 'Sites')
    await user.click(screen.getByRole('button', { name: 'Save view' }))
    await waitFor(() => expect(views).toHaveLength(1))
    expect(views[0].filters).toMatchObject({ range: '6h', template: 'top-talkers-site' })
    expect(views[0].filters).not.toHaveProperty('from')

    // Opened later, it asks again, up to that moment.
    await user.click(screen.getByRole('button', { name: 'Show service dependencies' }))
    const before = Date.now()
    await user.selectOptions(await screen.findByLabelText('Saved views'), 'v1')
    await waitFor(() => expect(asked).toHaveLength(2))
    expect(hours(asked[1])).toBe(6)
    expect(Date.parse(asked[1].to)).toBeGreaterThanOrEqual(before)
    expect(screen.getByLabelText('Time')).toHaveValue('6h')
  })

  test('another source brings its own fields, and the form says which there are', async () => {
    const user = userEvent.setup()
    renderApp('/explore?template=top-talkers-site')
    expect(await screen.findByLabelText('Measures')).toHaveValue('bps, pps')
    await user.selectOptions(screen.getByLabelText('Source / plane'), 'path')
    expect(screen.getByLabelText('Measures')).toHaveValue('loss_ratio, rtt_avg_ms')
    expect(screen.getByLabelText('Measures')).toHaveAccessibleDescription('loss_ratio, rtt_avg_ms')
    expect(screen.getByLabelText('Dimensions')).toHaveValue('target, hop, node')
    expect(screen.getByLabelText('Group by')).toHaveValue('hop')
    expect(screen.getByLabelText('Visualization')).toHaveValue('line')
  })

  test('reads and writes times in the zone the page shows', async () => {
    renderApp('/explore?from=2026-07-14T11:00:00Z&to=2026-07-14T12:00:00Z', {
      me: { time_zone: 'Asia/Kolkata' },
    })
    expect(await screen.findByLabelText('From')).toHaveValue('2026-07-14T16:30')
    expect(screen.getByLabelText('Time')).toHaveValue('')
  })

  test('fails closed on an older schema that does not advertise comparison', async () => {
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/explorer/schema')
          return jsonResponse({
            templates: sampleExplorerTemplates,
            visualizations: ['table', 'bar', 'line', 'timeline', 'topology'],
            max_rows: 500,
          })
        return base(input, init)
      }),
    )

    renderApp('/explore?template=service-dependencies')
    expect(await screen.findByRole('heading', { name: 'Explorer' })).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: 'Compare with another period' })).toBeDisabled()
    expect(screen.getByText(/current snapshot/i)).toBeInTheDocument()
  })
})
