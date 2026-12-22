// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

const view = (id: string, owner: string, shared: boolean) => ({
  id,
  tenant_id: '00000000-0000-0000-0000-000000000001',
  owner_id: owner,
  name: `Board ${id}`,
  preset: 'operator',
  shared,
  definition: {
    absolute_from: '2026-12-01T00:00:00Z',
    absolute_to: '2026-12-02T00:00:00Z',
    provenance: ['native control-plane APIs'],
    redaction_state: 'none',
    coverage_limitations: [],
    metrics: {},
  },
  created_at: '2026-12-02T00:00:00Z',
  updated_at: '2026-12-02T00:00:00Z',
})
const report = (id: string, dashboard: string, by: string) => ({
  id,
  dashboard_id: dashboard,
  format: 'csv',
  filename: `${id}.csv`,
  generated_by: by,
  generated_at: '2026-12-02T00:00:00Z',
  download_url: `/v1/dashboard-report-artifacts/${id}`,
})

// Serves the lists from arrays and removes what a DELETE names.
function serve() {
  const fallback = defaultFetch()
  const lists: Record<string, Array<{ id: string }>> = {
    '/v1/dashboards': [view('mine', 'u_test', true), view('theirs', 'u_other', true)],
    '/v1/dashboard-report-schedules': [
      {
        id: 'weekly',
        ...{ name: 'Weekly board', format: 'csv', cadence: 'weekly', enabled: true },
        ...{ next_run_at: '2026-12-09T00:00:00Z' },
      } as { id: string },
    ],
    '/v1/dashboard-report-artifacts': [
      report('from-mine', 'mine', 'scheduler'),
      report('from-theirs', 'theirs', 'scheduler'),
      report('by-me', 'theirs', 'u_test'),
    ],
  }
  const deleted: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (init?.method === 'DELETE') {
        const list = path.slice(0, path.lastIndexOf('/'))
        const id = path.slice(path.lastIndexOf('/') + 1)
        deleted.push(path)
        lists[list] = lists[list].filter((item) => item.id !== id)
        return new Response(null, { status: 204 })
      }
      if (lists[path]) return jsonResponse({ items: lists[path], destinations: [] })
      return fallback(input, init)
    }),
  )
  return deleted
}

test('a report, a schedule and a dashboard are deleted after one confirmation each', async () => {
  const deleted = serve()
  renderApp('/dashboards?view=mine', { me: { permissions: ['metrics.read', 'metrics.write'] } })
  for (const [name, path, warning] of [
    ['from-mine.csv', '/v1/dashboard-report-artifacts/from-mine', /cannot be undone/],
    ['Weekly board', '/v1/dashboard-report-schedules/weekly', /stay in the inbox/],
    ['Board mine', '/v1/dashboards/mine', /schedules other people made/],
  ] as const) {
    await userEvent.click(await screen.findByRole('button', { name: `Delete ${name}` }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(warning)).toBeInTheDocument()
    expect(deleted).not.toContain(path)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(deleted).toContain(path))
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: `Delete ${name}` })).not.toBeInTheDocument(),
    )
  }
})

test('Delete is offered only for what the server lets this user delete', async () => {
  serve()
  const { unmount } = renderApp('/dashboards?view=theirs', {
    me: { permissions: ['metrics.read', 'metrics.write'] },
  })
  expect(await screen.findByRole('button', { name: 'Delete by-me.csv' })).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Delete from-theirs.csv' })).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Delete Board theirs' })).not.toBeInTheDocument()
  unmount()
  renderApp('/dashboards?view=mine', { me: { permissions: ['metrics.read'] } })
  expect(await screen.findByText('from-mine.csv')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /^Delete / })).not.toBeInTheDocument()
})
