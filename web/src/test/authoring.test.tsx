// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'
import { jsonResponse } from './fetchStub'
import { specToInput, type TestSpec } from '../api/authoring'

const discover = {
  proposals: [
    {
      spec: {
        name: '203.0.113.10 (ICMP)',
        type: 'icmp',
        target: '203.0.113.10',
        interval_seconds: 60,
        timeout_seconds: 3,
        enabled: true,
      },
      rationale: 'Observed 9× on the flow plane with no monitoring test; suggest icmp.',
      score: 9,
      source: 'flow',
    },
  ],
}

const resolverName = {
  spec: {
    name: 'redbank.example (DNS)',
    type: 'dns',
    target: 'redbank.example',
    interval_seconds: 60,
    timeout_seconds: 3,
    enabled: true,
  },
  rationale: 'Looked up 42× through your resolvers with no test covering it; suggest dns.',
  score: 44,
  source: 'dns',
}

const proposal = {
  spec: {
    name: '9.9.9.9 (ICMP)',
    type: 'icmp',
    target: '9.9.9.9',
    interval_seconds: 60,
    timeout_seconds: 3,
    enabled: true,
  },
  rationale: 'Detected an IP address in the request.',
  source: 'heuristic',
}

function stub(authorSpec: TestSpec = proposal.spec, extra: typeof discover.proposals = []) {
  const posts: Array<{ url: string; body: Record<string, unknown> | undefined }> = []
  const createdTargets = new Set<string>()
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const body = init?.body
        ? (JSON.parse(String(init.body)) as Record<string, unknown>)
        : undefined
      if (init?.method === 'POST') posts.push({ url, body })
      if (url.endsWith('/v1/tests') && init?.method === 'POST') {
        if (typeof body?.target === 'string') createdTargets.add(body.target)
        return jsonResponse({ id: 't9', ...body, params: {}, created_at: '', updated_at: '' }, 201)
      }
      if (url.endsWith('/v1/tests')) return jsonResponse({ items: [] })
      if (url.endsWith('/v1/agents')) return jsonResponse({ items: [] })
      if (url.endsWith('/v1/ai/discover')) {
        return jsonResponse({
          proposals: [...extra, ...discover.proposals].filter(
            (p) => !createdTargets.has(p.spec.target),
          ),
        })
      }
      if (url.endsWith('/v1/ai/author')) return jsonResponse({ ...proposal, spec: authorSpec })
      return jsonResponse({ error: { code: 'x', message: 'no route' } }, 404)
    }),
  )
  return posts
}

describe('AI test authoring', () => {
  test('preserves reviewed parameters and disabled state', () => {
    const spec = { ...proposal.spec, enabled: false, params: { count: '2' } }
    expect(specToInput(spec)).toEqual(spec)
  })

  test('offers per-suggestion private-target consent only to authorized operators', async () => {
    const inside = {
      ...discover.proposals[0],
      spec: { ...discover.proposals[0].spec, target: '10.0.0.10' },
    }
    const posts = stub(undefined, [inside])
    const { unmount } = renderApp('/targets', {
      me: { permissions: ['ai.query', 'test.write', 'test.allow_private'] },
    })
    const consent = await screen.findByRole('checkbox', { name: /let the test ask 10.0.0.10/i })
    expect(consent).not.toBeChecked()
    // A public address needs no such word.
    expect(screen.getAllByRole('checkbox', { name: /let the test ask/i })).toHaveLength(1)
    // Without it the test would be made and then not run, so it is not made.
    const add = screen.getByRole('button', { name: 'Add 10.0.0.10' })
    expect(add).toBeDisabled()
    expect(add).toHaveAccessibleDescription(/^Tick the box first/)
    fireEvent.click(consent)
    expect(screen.queryByText(/^Tick the box first/)).toBeNull()
    fireEvent.click(add)
    await screen.findByText(/test created/i)
    expect(posts.find((p) => p.url.endsWith('/v1/tests'))?.body?.params).toEqual({
      allow_private_targets: 'true',
    })
    unmount()

    stub(undefined, [inside])
    renderApp('/targets', { me: { permissions: ['ai.query', 'test.write'] } })
    expect(await screen.findByText(/10.0.0.10 is inside your network/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add 10.0.0.10' })).toBeDisabled()
  })

  test.each([false, true])(
    'model output cannot opt into private targets (permission=%s)',
    async (authorized) => {
      const posts = stub({
        ...proposal.spec,
        enabled: false,
        params: { count: '2', allow_private_targets: 'true' },
      })
      renderApp('/targets', {
        me: {
          permissions: ['ai.query', 'test.write', ...(authorized ? ['test.allow_private'] : [])],
        },
      })
      await screen.findByText('203.0.113.10')
      fireEvent.change(screen.getByLabelText(/describe a test/i), {
        target: { value: 'ping 9.9.9.9' },
      })
      fireEvent.click(screen.getByRole('button', { name: /propose a test/i }))
      await screen.findByText('9.9.9.9 (ICMP)')
      expect(screen.queryByRole('checkbox', { name: /let the test ask/i })).toBeNull()
      fireEvent.click(screen.getByRole('button', { name: /create test/i }))
      await screen.findByText(/test created/i)
      expect(posts.find((p) => p.url.endsWith('/v1/tests'))?.body).toMatchObject({
        enabled: false,
        params: { count: '2' },
      })
      expect(posts.find((p) => p.url.endsWith('/v1/tests'))?.body?.params).not.toHaveProperty(
        'allow_private_targets',
      )
    },
  )

  test('lists suggestions and creates an authored test on confirmation (review-and-apply)', async () => {
    const posts = stub()
    renderApp('/targets', { me: { permissions: ['test.read', 'test.write'] } })
    await screen.findByRole('heading', { name: /author with ai/i })

    // Auto-discovery proposes an observed-but-unmonitored target.
    await screen.findByText('203.0.113.10')
    expect(screen.getByText(/observed 9× on the flow plane/i)).toBeInTheDocument()

    // Author from natural language → a proposal appears (nothing created yet).
    fireEvent.change(screen.getByLabelText(/describe a test/i), {
      target: { value: 'ping 9.9.9.9' },
    })
    fireEvent.click(screen.getByRole('button', { name: /propose a test/i }))
    await screen.findByText('9.9.9.9 (ICMP)')
    const code = screen.getByLabelText('View as YAML')
    expect(code).toHaveTextContent('kind: Test')
    expect(code).toHaveTextContent('target: 9.9.9.9')
    expect(posts.some((p) => p.url.endsWith('/v1/tests'))).toBe(false) // not created on propose

    // Confirm → the test is created.
    fireEvent.click(screen.getByRole('button', { name: /create test/i }))
    await screen.findByText(/test created/i)
    expect(posts.some((p) => p.url.endsWith('/v1/tests') && p.body?.target === '9.9.9.9')).toBe(
      true,
    )
  })

  test('AI query permission alone does not request test proposals or telemetry suggestions', async () => {
    const posts = stub()
    renderApp('/targets', { me: { permissions: ['test.read', 'ai.query'] } })
    await screen.findByRole('heading', { name: 'Read-only access' })
    expect(screen.queryByLabelText('Describe a test')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Propose a test' })).not.toBeInTheDocument()
    expect(posts.some((request) => request.url.includes('/v1/ai/'))).toBe(false)
  })

  test('keeps a flow-derived suggestion propose-only until the operator presses Add', async () => {
    const posts = stub()
    renderApp('/targets', { me: { permissions: ['ai.query', 'test.write'] } })
    await screen.findByText('203.0.113.10')
    expect(screen.getByText(/observed 9× on the flow plane/i)).toBeInTheDocument()
    expect(posts.some((p) => p.url.endsWith('/v1/tests'))).toBe(false)

    fireEvent.click(screen.getByRole('button', { name: 'Add 203.0.113.10' }))
    await screen.findByText(/test created/i)
    expect(
      posts.some(
        (p) =>
          p.url.endsWith('/v1/tests') &&
          p.body?.target === '203.0.113.10' &&
          p.body?.type === 'icmp',
      ),
    ).toBe(true)
    await screen.findByText(/no suggestions yet/i)
    expect(screen.queryByRole('button', { name: /^Add / })).not.toBeInTheDocument()
    expect(posts.filter((p) => p.url.endsWith('/v1/ai/discover'))).toHaveLength(2)
  })

  test('adds one resolver-name suggestion by its own Add button and keeps the others', async () => {
    const posts = stub(proposal.spec, [resolverName])
    renderApp('/targets', { me: { permissions: ['ai.query', 'test.write'] } })
    await screen.findByText('redbank.example')
    expect(screen.getByText(/looked up 42× through your resolvers/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Add redbank.example' }))
    await screen.findByText(/test created/i)
    expect(
      posts.some(
        (p) =>
          p.url.endsWith('/v1/tests') &&
          p.body?.target === 'redbank.example' &&
          p.body?.type === 'dns',
      ),
    ).toBe(true)
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Add redbank.example' })).not.toBeInTheDocument(),
    )
    expect(screen.getByRole('button', { name: 'Add 203.0.113.10' })).toBeInTheDocument()
  })

  test('the authoring surface has no a11y violations', async () => {
    stub()
    const { container } = renderApp('/targets', {
      me: { permissions: ['ai.query', 'test.write'] },
    })
    await screen.findByRole('heading', { name: /author with ai/i })
    await screen.findByText('203.0.113.10')
    expect(await axe(container)).toHaveNoViolations()
  })
})
