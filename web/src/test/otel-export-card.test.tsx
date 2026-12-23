// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import type { OTLPExport } from '../api/otlp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const saved: OTLPExport = {
  configured: true,
  endpoint: 'https://collector.acme.example:4318',
  header: 'X-Api-Key',
  has_secret: true,
  enabled: true,
  updated_at: '2026-06-04T12:00:00Z',
}

function backend(settings: OTLPExport, refuse = false) {
  const sent: { method: string; path: string; body?: unknown }[] = []
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (!path.startsWith('/v1/otlp-export')) return base(input, init)
    const method = init?.method ?? 'GET'
    if (method === 'GET') return jsonResponse(settings)
    sent.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined })
    if (method === 'DELETE') {
      settings = { configured: false, has_secret: false, enabled: false }
      return new Response(null, { status: 204 })
    }
    if (method === 'PUT') {
      settings = saved
      return jsonResponse(settings)
    }
    if (!refuse) {
      settings = { ...settings, last_sent_at: '2026-06-04T12:01:00Z' }
      return jsonResponse({ accepted: true }, 202)
    }
    const problem = 'the receiver did not accept the key (401)'
    settings = { ...settings, failed_at: '2026-06-04T12:01:00Z', problem }
    return jsonResponse(
      { error: { code: 'unavailable', message: `the test did not arrive: ${problem}` } },
      503,
    )
  })
  return sent
}

async function card(permissions = ['metrics.read', 'metrics.write']) {
  renderApp('/admin?section=fleet', { me: { permissions } })
  const heading = await screen.findByRole('heading', { name: 'Send test results to OpenTelemetry' })
  return within(heading.closest('section') as HTMLElement)
}

test('saving a destination tries it at once, and keeps a stored key without showing it', async () => {
  const sent = backend({ configured: false, has_secret: false, enabled: false })
  const view = await card()
  await userEvent.type(await view.findByLabelText('Where to send them'), saved.endpoint!)
  await userEvent.type(view.getByLabelText('Header (optional)'), 'X-Api-Key')
  await userEvent.type(view.getByLabelText('Its value'), 's3cret')
  await userEvent.click(view.getByRole('button', { name: 'Save and try it' }))
  expect(await view.findByText('Arriving')).toBeInTheDocument()
  expect(sent).toEqual([
    {
      method: 'PUT',
      path: '/v1/otlp-export',
      body: { endpoint: saved.endpoint, header: 'X-Api-Key', secret: 's3cret', enabled: true },
    },
    { method: 'POST', path: '/v1/otlp-export/test', body: undefined },
  ])
  expect(view.getByLabelText('Its value')).toHaveValue('')
  expect(view.getByText('Leave it empty to keep the stored one.')).toBeInTheDocument()
})

test('says in words why results do not arrive, and forgets a destination when told to', async () => {
  const sent = backend(saved, true)
  const view = await card()
  await userEvent.click(await view.findByRole('button', { name: 'Send a test message' }))
  expect(await view.findByRole('alert')).toHaveTextContent('did not accept the key (401)')
  expect(await view.findByText('Not arriving')).toBeInTheDocument()
  expect(view.getByText(/tried again every minute/)).toBeInTheDocument()
  await userEvent.click(view.getByRole('button', { name: 'Stop and forget' }))
  await userEvent.click(
    within(await screen.findByRole('dialog')).getByRole('button', { name: 'Stop and forget' }),
  )
  await waitFor(() => expect(sent.at(-1)).toMatchObject({ method: 'DELETE' }))
  await waitFor(() => expect(view.queryByRole('button', { name: 'Stop and forget' })).toBeNull())
})

test('a reader sees where results go and cannot change it', async () => {
  backend({ ...saved, last_sent_at: '2026-06-04T12:01:00Z' })
  const view = await card(['metrics.read'])
  expect(await view.findByLabelText('Where to send them')).toBeDisabled()
  expect(view.queryByRole('button', { name: 'Save and try it' })).toBeNull()
})
