// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { defaultFetch, jsonResponse } from './fetchStub'
import { renderApp } from './renderApp'

interface Token {
  id: string
  name: string
  created_at: string
  last_used_at?: string
  revoked_at?: string
}

function stub(receiver: { http_port?: number; grpc_port?: number }, tokens: Token[]) {
  const sent: { method: string; url: string; body?: unknown }[] = []
  const base = defaultFetch()
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input)
    const method = init?.method ?? 'GET'
    if (url.includes('/v1/otlp/traces'))
      return jsonResponse({
        spans: [
          {
            trace_id: 'a'.repeat(32),
            span_id: 'b'.repeat(16),
            name: 'GET /checkout',
            service: 'checkout',
            start: '2026-06-04T12:00:00Z',
            duration: 1_950_000_000,
            status_code: 'error',
          },
        ],
      })
    if (!url.includes('/v1/otlp-tokens')) return base(input, init)
    if (method === 'GET') return jsonResponse({ items: tokens, receiver })
    sent.push({
      method,
      url: url.slice(url.indexOf('/v1/')),
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    })
    if (method === 'DELETE') {
      tokens = []
      return new Response(null, { status: 204 })
    }
    tokens = [{ id: 't1', name: 'checkout', created_at: '2026-06-04T12:00:00Z' }]
    return jsonResponse({ id: 't1', name: 'checkout', token: 'f00d' }, 201)
  })
  return sent
}

const card = async () => {
  const heading = await screen.findByRole('heading', { name: 'OpenTelemetry' })
  return within(heading.closest('section') ?? (heading.parentElement?.parentElement as HTMLElement))
}

describe('OpenTelemetry in Admin', () => {
  test('makes a token once with settings to paste, shows what arrives, and revokes', async () => {
    const sent = stub({ http_port: 4318 }, [])
    renderApp('/admin?section=fleet', {
      me: { permissions: ['agent.read', 'metrics.read', 'metrics.write'] },
    })
    const user = userEvent.setup()
    expect(await screen.findByText('OTLP over HTTP on port 4318')).toBeInTheDocument()
    expect(await screen.findByText('GET /checkout')).toBeInTheDocument()
    expect(screen.getByText(/1,950/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('New token for'), 'checkout')
    await user.click(screen.getByRole('button', { name: 'Make token' }))
    const settings = await screen.findByLabelText('OpenTelemetry settings')
    expect(settings).toHaveTextContent('OTEL_EXPORTER_OTLP_ENDPOINT=https://localhost:4318')
    expect(settings).toHaveTextContent('authorization=Bearer f00d')
    expect(sent).toEqual([{ method: 'POST', url: '/v1/otlp-tokens', body: { name: 'checkout' } }])
    await user.click(await screen.findByRole('button', { name: 'Revoke checkout' }))
    await user.click(await screen.findByRole('button', { name: 'Revoke token' }))
    await waitFor(() =>
      expect(sent[1]).toEqual({ method: 'DELETE', url: '/v1/otlp-tokens/t1', body: undefined }),
    )
    expect(await screen.findByText('No token yet')).toBeInTheDocument()
  })

  test('says that nothing listens, and hides what the reader cannot do', async () => {
    stub({}, [])
    renderApp('/admin?section=fleet', { me: { permissions: ['agent.read', 'metrics.read'] } })
    expect(await screen.findByText(/takes no OpenTelemetry data yet/)).toBeInTheDocument()
    expect((await card()).queryByRole('button', { name: 'Make token' })).not.toBeInTheDocument()
    expect(screen.queryByText('Newest spans')).not.toBeInTheDocument()
  })
})
