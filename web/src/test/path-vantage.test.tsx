// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { samplePath } from './pathFixture'

const agent = '0961176d-13bf-4dc4-9be7-5468c4882b59'
const other = '22222222-2222-4222-8222-222222222222'

// G1 (blind test): the Path page reads a test's route from the control plane
// or from one of the agents that run it, and says which.
describe('path vantages', () => {
  test('switches between the control plane and an agent, and explains an agent with no trace', async () => {
    const base = defaultFetch()
    const reads: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'https://probectl.invalid')
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [
              {
                id: 't1',
                name: 'shop',
                type: 'http',
                target: 'https://shop.example/',
                interval_seconds: 60,
                enabled: true,
              },
            ],
          })
        if (p === '/v1/tests/t1/path/vantages')
          return jsonResponse({
            items: [
              { vantage: 'control_plane', label: 'Control plane' },
              {
                vantage: `agent:${agent}`,
                label: 'Agent edge-paris',
                agent_id: agent,
                agent_name: 'edge-paris',
              },
              {
                vantage: `agent:${other}`,
                label: 'Agent edge-quiet',
                agent_id: other,
                agent_name: 'edge-quiet',
              },
            ],
          })
        if (p === '/v1/tests/t1/path') {
          const vantage = url.searchParams.get('vantage') ?? 'control_plane'
          reads.push(vantage)
          if (vantage === `agent:${other}`)
            return jsonResponse({ error: { code: 'not_found', message: 'no path' } }, 404)
          return jsonResponse({ ...samplePath, vantage })
        }
        if (p === '/v1/tests/t1/path/history') return jsonResponse({ items: [] })
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    expect(
      await screen.findByText('Traced from the control plane, not from an agent'),
    ).toBeInTheDocument()
    const from = await screen.findByLabelText('Traced from')
    await screen.findByRole('option', { name: 'Agent edge-paris' })
    await userEvent.selectOptions(from, `agent:${agent}`)
    expect(
      await screen.findByText('Traced from agent edge-paris, the route its probes take'),
    ).toBeInTheDocument()
    await userEvent.selectOptions(from, `agent:${other}`)
    expect(
      await screen.findByText('Agent edge-quiet has not traced this test yet'),
    ).toBeInTheDocument()
    await waitFor(() =>
      expect(reads).toEqual(['control_plane', `agent:${agent}`, `agent:${other}`]),
    )
  })

  // DPR-1105: a new test has no path, or only one an agent traced. The page
  // opens on what exists and never asks for a path the server said is absent.
  test.each([
    [
      'the agent that traced it',
      true,
      'Traced from agent edge-paris, the route its probes take',
      [`agent:${agent}`],
    ],
    ['an offer to discover one', false, 'No path discovered yet', []],
  ])('with no control-plane path, opens on %s', async (_, traced, shown, expected) => {
    const base = defaultFetch()
    const reads: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'https://probectl.invalid')
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [{ id: 't1', name: 'shop', type: 'http', target: 'https://shop.example/' }],
          })
        if (p === '/v1/tests/t1/path/vantages')
          return jsonResponse({
            items: [
              { vantage: 'control_plane', label: 'Control plane', has_path: false },
              {
                vantage: `agent:${agent}`,
                label: 'Agent edge-paris',
                agent_id: agent,
                agent_name: 'edge-paris',
                has_path: traced,
              },
            ],
          })
        if (p === '/v1/tests/t1/path') {
          const vantage = url.searchParams.get('vantage') ?? 'control_plane'
          reads.push(vantage)
          return jsonResponse({ ...samplePath, vantage })
        }
        if (p === '/v1/tests/t1/path/history') return jsonResponse({ items: [] })
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    expect(await screen.findByText(shown)).toBeInTheDocument()
    expect(reads).toEqual(expected)
  })

  test('names nobody as the origin of a path before it is known who traced it', async () => {
    const base = defaultFetch()
    let answer: (vantages: Response) => void = () => {}
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [{ id: 't1', name: 'call', type: 'agent', target: other, params: {} }],
          })
        if (p === '/v1/tests/t1/path/vantages')
          return new Promise<Response>((resolve) => {
            answer = resolve
          })
        if (p === '/v1/tests/t1/path')
          return jsonResponse({ ...samplePath, vantage: `agent:${agent}` })
        if (p === '/v1/tests/t1/path/history')
          return jsonResponse({
            items: [
              {
                id: 'r1',
                observed_at: '2026-12-24T01:36:27Z',
                path: { ...samplePath, vantage: `agent:${agent}` },
              },
            ],
          })
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    expect(await screen.findByLabelText('Traced from')).toHaveDisplayValue('Loading…')
    expect(await screen.findByText('Discovering path…')).toBeInTheDocument()
    expect(screen.queryByText(/control plane|control_plane/i)).toBeNull()
    expect(screen.queryByText(new RegExp(other))).toBeNull()
    answer(
      jsonResponse({
        items: [
          {
            vantage: `agent:${agent}`,
            label: 'Agent branch',
            agent_id: agent,
            agent_name: 'branch',
            direction: 'forward',
            peer_agent_id: other,
            peer_agent_name: 'hq',
            has_path: true,
          },
        ],
      }),
    )
    expect(await screen.findByText('Path to agent hq')).toBeInTheDocument()
    expect(screen.getByLabelText('Traced from')).toHaveDisplayValue('branch → hq')
  })

  test('keeps no path back when the server cannot say who traced it', async () => {
    const base = defaultFetch()
    let asked = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [{ id: 't1', name: 'shop', type: 'http', target: 'https://shop.example/' }],
          })
        if (p === '/v1/tests/t1/path/vantages')
          // Refused once, and then without an answer: the page asks again by itself.
          return (asked += 1) === 1
            ? jsonResponse({ error: { code: 'unavailable', message: 'try again' } }, 503)
            : new Promise<Response>(() => {})
        if (p === '/v1/tests/t1/path/history')
          return jsonResponse({
            items: [{ id: 'r1', observed_at: '2026-12-24T01:36:27Z', path: samplePath }],
          })
        return base(input, init)
      }),
    )
    renderApp('/path', { me: { permissions: ['test.read'] } })
    expect(await screen.findByText('Destination reached')).toBeInTheDocument()
  })
})
