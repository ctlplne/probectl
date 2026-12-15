// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import React from 'react'
import { afterEach, describe, expect, test, vi } from 'vitest'
import { act, render, renderHook, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { DataGrid, DataGridToolbar } from '../components/DataGrid'
import { ModuleKpiStrip } from '../components/ModuleKpiStrip'
import { PageTabs } from '../components/PageTabs'
import { useDeleteFlowFilter, useFlowFilters, useSaveFlowFilter } from '../api/flowFilters'
import {
  emptyCompliancePoint,
  emptyFlowEvidence,
  validCompliancePoint,
  validFlowEvidence,
} from '../routes/complianceFlowReportModel'

afterEach(() => vi.unstubAllGlobals())

interface Row {
  id: string
  name: string
}

const columns = [{ key: 'name', header: 'Name', render: (row: Row) => row.name }]

describe('DataGrid', () => {
  test('names the section, renders its banner and counts the rows on screen', () => {
    render(
      <DataGrid
        caption="Agents"
        columns={columns}
        rows={[{ id: 'a', name: 'edge-1' }]}
        rowKey={(row) => row.id}
        banner={<span>Coverage is partial</span>}
        filters={<span>Site filter</span>}
        actions={<button type="button">Export</button>}
      />,
    )
    expect(screen.getByRole('region', { name: 'Agents' })).toBeInTheDocument()
    expect(screen.getByText('Coverage is partial')).toBeInTheDocument()
    expect(screen.getByText('Site filter')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Export' })).toBeInTheDocument()
    expect(screen.getByText('1 row')).toBeInTheDocument()
    expect(screen.getByText('edge-1')).toBeInTheDocument()
  })

  test('states the server total only when it differs from the rows shown', () => {
    const { rerender, container } = render(<DataGridToolbar shown={2} total={9} />)
    expect(screen.getByText('Showing 2 of 9')).toBeInTheDocument()
    rerender(<DataGridToolbar shown={2} total={2} />)
    expect(screen.getByText('2 rows')).toBeInTheDocument()
    rerender(<DataGridToolbar />)
    expect(container.querySelector('[data-grid-count]')).toBeNull()
  })
})

describe('PageTabs', () => {
  test('marks only the current tab and shows a badge when one is given', () => {
    render(
      <MemoryRouter initialEntries={['/fleet/agents']}>
        <PageTabs
          tabs={[
            { to: '/fleet/agents', label: 'Agents', badge: 4 },
            { to: '/fleet/sites', label: 'Sites' },
          ]}
        />
      </MemoryRouter>,
    )
    expect(screen.getByText('Agents')).toHaveAttribute('aria-current', 'page')
    expect(screen.getByText('Sites')).not.toHaveAttribute('aria-current')
    expect(screen.getByText('4')).toBeInTheDocument()
    expect(screen.getAllByRole('link')).toHaveLength(2)
  })
})

describe('ModuleKpiStrip', () => {
  test('renders nothing without items and every tone with its detail', () => {
    const { container, rerender } = render(<ModuleKpiStrip caption="Fleet summary" items={[]} />)
    expect(container).toBeEmptyDOMElement()
    const tones = ['success', 'warning', 'danger', 'info', 'accent', 'neutral'] as const
    rerender(
      <ModuleKpiStrip
        caption="Fleet summary"
        items={[
          ...tones.map((tone) => ({
            id: tone,
            label: `Label ${tone}`,
            value: `value-${tone}`,
            tone,
            qualifier: `q-${tone}`,
            detail: `detail-${tone}`,
          })),
          { id: 'plain', label: 'Plain', value: '7' },
        ]}
      />,
    )
    expect(screen.getByLabelText('Fleet summary')).toBeInTheDocument()
    for (const tone of tones) {
      expect(screen.getByText(`value-${tone}`)).toBeInTheDocument()
      expect(screen.getByText(`q-${tone}`)).toBeInTheDocument()
      expect(screen.getByText(`detail-${tone}`)).toBeInTheDocument()
    }
    expect(container.querySelector('[data-kpi="plain"]')).not.toBeNull()
  })
})

describe('compliance flow evidence model', () => {
  const point = {
    context_id: '11111111-1111-4111-8111-111111111111',
    entity_id: '22222222-2222-4222-8222-222222222222',
  }

  test('a new draft starts with one empty, invalid point', () => {
    const draft = emptyFlowEvidence()
    expect(draft.value.sources).toEqual([emptyCompliancePoint()])
    expect(validCompliancePoint(draft.value.sources[0])).toBe(false)
    expect(validCompliancePoint(undefined)).toBe(false)
    expect(validFlowEvidence(draft)).toBeFalsy()
  })

  test('requires a policy, distinct points and a zone for cardholder controls', () => {
    const value = { lookback: '24h', sources: [point], policy: 'deny-by-default' }
    expect(validCompliancePoint(point)).toBe(true)
    expect(validFlowEvidence({ control: 'SC.L2-3.13.1', value })).toBeTruthy()
    expect(
      validFlowEvidence({ control: 'SC.L2-3.13.1', value: { ...value, policy: ' ' } }),
    ).toBeFalsy()
    expect(
      validFlowEvidence({ control: 'SI.L2-3.14.6', value: { lookback: '24h', sources: [point] } }),
    ).toBeTruthy()
    expect(
      validFlowEvidence({ control: 'SC.L2-3.13.1', value: { ...value, sources: [point, point] } }),
    ).toBeFalsy()
    expect(validFlowEvidence({ control: '1.3.1', value })).toBeFalsy()
    expect(
      validFlowEvidence({ control: '1.3.1', value: { ...value, protected_zone: 'cde' } }),
    ).toBeTruthy()
  })
})

describe('saved flow filter hooks', () => {
  function setup() {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const wrapper = ({ children }: { children: React.ReactNode }) => (
      <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    )
    const fetchMock = vi.fn<typeof fetch>(
      async () =>
        new Response('{"items":[]}', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    )
    vi.stubGlobal('fetch', fetchMock)
    const calls = () =>
      fetchMock.mock.calls.map(([input, init]) => ({
        url: String(input instanceof Request ? input.url : input),
        method: (input instanceof Request ? input.method : init?.method) ?? 'GET',
      }))
    return { wrapper, calls }
  }
  const expression = { op: 'and', filters: [] } as never

  test('lists a page with the cursor encoded', async () => {
    const { wrapper, calls } = setup()
    renderHook(() => useFlowFilters('a/b', 'user-1'), { wrapper })
    await waitFor(() => expect(calls()).toHaveLength(1))
    expect(calls()[0].url).toContain('/explorer/flow-filters?limit=100&after=a%2Fb')
  })

  test('creates without an id, replaces with one, and deletes an exact version', async () => {
    const { wrapper, calls } = setup()
    const save = renderHook(() => useSaveFlowFilter(), { wrapper })
    const remove = renderHook(() => useDeleteFlowFilter(), { wrapper })
    await act(async () => {
      await save.result.current.mutateAsync({ name: 'n', description: 'd', expression })
      await save.result.current.mutateAsync({
        id: 'x/y',
        version_text: '3',
        name: 'n',
        description: 'd',
        expression,
      })
      await remove.result.current.mutateAsync({ id: 'x/y', version_text: '3 4' }).catch(() => {})
    })
    const seen = calls()
    expect(seen[0].method).toBe('POST')
    expect(seen[0].url).toMatch(/\/explorer\/flow-filters$/)
    expect(seen[1].method).toBe('PUT')
    expect(seen[1].url).toContain('/explorer/flow-filters/x%2Fy')
    expect(seen[2].method).toBe('DELETE')
    expect(seen[2].url).toContain('/explorer/flow-filters/x%2Fy?version=3%204')
  })
})
