// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { axe } from 'jest-axe'
import { afterEach, describe, expect, test, vi } from 'vitest'
import { apiFetch, setDemoTransportIsolation } from '../api/client'
import { DEMO_PAGES, DEMO_PAGE_PATHS } from '../demo/demoPages'
import { NAV } from '../nav/ia'
import { defaultFetch } from './fetchStub'
import { renderApp } from './renderApp'

afterEach(() => setDemoTransportIsolation(false))

function requestedPaths(fetcher: ReturnType<typeof vi.fn>): string[] {
  return fetcher.mock.calls.map(([input]) => {
    const raw =
      typeof input === 'string' ? input : input instanceof URL ? input.href : (input as Request).url
    return new URL(raw, 'https://probectl.test').pathname
  })
}

describe('transport-isolated demo mode', () => {
  test('every tenant menu has a populated demo definition', () => {
    // Every navigation item must have a page. The reverse is NOT required: a
    // route can have its own sample surface without being a top-level menu
    // entry, which is what the per-plane pages are (DPR-145). The shape contract
    // below then applies to every page, nav item or not, so the extra ones are
    // held to the same standard rather than escaping the check.
    const paths = [...DEMO_PAGE_PATHS].sort()
    for (const item of NAV) {
      expect(paths, `nav item ${item.to} has no demo page`).toContain(item.to)
    }
    for (const path of paths) {
      const page = DEMO_PAGES[path]
      expect(page.path, `${path} path`).toBe(path)
      expect(page.metrics, `${path} metrics`).toHaveLength(4)
      expect(page.primary.rows.length, `${path} primary rows`).toBeGreaterThanOrEqual(3)
      expect(page.secondary.rows.length, `${path} secondary rows`).toBeGreaterThanOrEqual(3)
      for (const panel of [page.primary, page.secondary]) {
        for (const sample of panel.rows) {
          expect(sample.cells, `${path}/${panel.title}/${sample.id}`).toHaveLength(
            panel.columns.length,
          )
        }
      }
    }
  })

  test('is persistent, route-aware, unmistakable, and never mounts live tenant routes', async () => {
    const fetcher = defaultFetch() as ReturnType<typeof vi.fn>
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets?demo=1')

    expect(
      await screen.findByRole('heading', { name: /targets & active tests/i }),
    ).toBeInTheDocument()
    expect(screen.getByLabelText(/demo mode is active/i)).toBeInTheDocument()
    expect(screen.getAllByText('Demo data')).toHaveLength(7)
    expect(screen.getByRole('table', { name: /active tests demo data/i })).toHaveTextContent(
      'checkout-http',
    )
    expect(screen.queryByRole('heading', { name: /targets & tests/i })).toBeNull()
    expect(requestedPaths(fetcher)).not.toContain('/v1/tests')
    expect(requestedPaths(fetcher)).not.toContain('/v1/alerts')

    await userEvent.click(screen.getByRole('link', { name: /incidents/i }))
    expect(screen.getByLabelText(/demo mode is active/i)).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: /^incidents$/i })).toBeInTheDocument()
    expect(screen.getByText('Checkout latency regression')).toBeInTheDocument()
    expect(requestedPaths(fetcher)).not.toContain('/v1/incidents')
  })

  test('mounts the real incident clock on sample props, still without live queries', async () => {
    const fetcher = defaultFetch() as ReturnType<typeof vi.fn>
    vi.stubGlobal('fetch', fetcher)
    renderApp('/incidents?demo=1')

    const clock = await screen.findByRole('list', { name: /sample checkout incident timeline/i })
    expect(within(clock).getByRole('button', { name: /as path changed/i })).toBeInTheDocument()

    await userEvent.click(within(clock).getByRole('button', { name: /as path changed/i }))
    expect(
      screen.getByText(/selected evidence: as path changed for the checkout prefix/i),
    ).toBeInTheDocument()

    // The viz panel carries its own Demo data badge: header + 4 metrics + viz + 2 tables.
    expect(screen.getAllByText('Demo data')).toHaveLength(8)
    expect(requestedPaths(fetcher)).not.toContain('/v1/incidents')
  })

  test('mounts the real path graph on sample props, still without live queries', async () => {
    const fetcher = defaultFetch() as ReturnType<typeof vi.fn>
    vi.stubGlobal('fetch', fetcher)
    renderApp('/path?demo=1')

    expect(await screen.findByRole('heading', { name: /path analysis/i })).toBeInTheDocument()
    const graph = await screen.findByRole('group', { name: /network path to checkout\.example/i })

    await userEvent.click(within(graph).getByRole('button', { name: /192\.0\.2\.9/i }))
    expect(screen.getByText(/selected hop: ttl 6 · 192\.0\.2\.9/i)).toBeInTheDocument()

    // The tour mirrors the live page's secondary views on the same sample hops.
    await userEvent.click(screen.getByRole('button', { name: /latency profile/i }))
    expect(
      await screen.findByRole('group', { name: /latency by hop to checkout\.example/i }),
    ).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^geography$/i }))
    const geo = await screen.findByRole('group', { name: /geographic path to checkout\.example/i })
    expect(within(geo).getByRole('button', { name: /ashburn/i })).toBeInTheDocument()
    expect(screen.getByText(/responders without location/i)).toBeInTheDocument()

    expect(requestedPaths(fetcher)).not.toContain('/v1/tests')
    expect(requestedPaths(fetcher)).not.toContain(
      '/v1/tests/10000000-0000-4000-8000-000000000001/path',
    )
    expect(requestedPaths(fetcher)).not.toContain(
      '/v1/tests/10000000-0000-4000-8000-000000000001/path/history',
    )
  })

  test('renders a populated and accessible dashboard without live dashboard queries', async () => {
    const fetcher = defaultFetch() as ReturnType<typeof vi.fn>
    vi.stubGlobal('fetch', fetcher)
    const { container } = renderApp('/dashboards?demo=1')

    expect(await screen.findByRole('heading', { name: /^dashboards$/i })).toBeInTheDocument()
    expect(screen.getByText('99.94%')).toBeInTheDocument()
    expect(screen.getByRole('table', { name: /service health demo data/i })).toHaveTextContent(
      'checkout',
    )
    expect(
      screen.getByRole('table', { name: /current operator queue demo data/i }),
    ).toHaveTextContent('Network SRE')

    // The sample latency chart mounts (or honestly falls back to its table
    // twin) before the accessibility assertion runs.
    expect(
      await screen.findByRole('table', { name: /checkout vs payments p95 latency/i }),
    ).toBeInTheDocument()

    expect(requestedPaths(fetcher)).not.toContain('/v1/dashboards')
    expect(requestedPaths(fetcher)).not.toContain('/v1/incidents')
    expect(requestedPaths(fetcher)).not.toContain('/v1/results/history')
    expect(await axe(container)).toHaveNoViolations()
  })

  test('Shift+D exits in one keyboard command and only then permits the live route query', async () => {
    const fetcher = defaultFetch() as ReturnType<typeof vi.fn>
    vi.stubGlobal('fetch', fetcher)
    renderApp('/targets?demo=1')
    await screen.findByLabelText(/demo mode is active/i)

    // Typing a capital D is not a command.
    const field = document.body.appendChild(document.createElement('input'))
    fireEvent.keyDown(field, { key: 'D', shiftKey: true })
    field.remove()
    expect(screen.getByLabelText(/demo mode is active/i)).toBeInTheDocument()

    fireEvent.keyDown(document, { key: 'D', shiftKey: true })

    await waitFor(() => expect(screen.queryByLabelText(/demo mode is active/i)).toBeNull())
    expect(await screen.findByRole('heading', { name: /targets & tests/i })).toBeInTheDocument()
    await waitFor(() => expect(requestedPaths(fetcher)).toContain('/v1/tests'))
    expect(screen.queryByLabelText(/sample preview/i)).toBeNull()
  })

  test('the API client fails closed if a future demo component attempts a live request', async () => {
    const fetcher = vi.fn()
    vi.stubGlobal('fetch', fetcher)
    setDemoTransportIsolation(true)

    await expect(apiFetch('/alerts')).rejects.toThrow(/live tenant APIs are disabled/i)
    expect(fetcher).not.toHaveBeenCalled()
  })
})

// DPR-146: the demo workspace exists so a screenshot can be shared. Sample data
// that uses real private address space defeats that: a reader cannot tell a
// demo 10.0.2.1 from a customer's, and neither can a secret/PII scanner. RFC
// 5737 reserves three ranges for exactly this purpose, and the demo fixtures
// must stay inside them.
describe('demo fixtures are safe to publish', () => {
  it('uses documentation address space, never private or loopback', async () => {
    const fs = await import('node:fs/promises')
    const path = await import('node:path')
    const dir = path.resolve(__dirname, '..', 'demo')
    const entries = await fs.readdir(dir)
    const offenders: string[] = []
    // RFC1918 and loopback. RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
    // 203.0.113.0/24) is what these fixtures should use instead.
    const banned =
      /\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|127(?:\.\d{1,3}){3})\b/g
    for (const name of entries) {
      if (!/\.(ts|tsx)$/.test(name)) continue
      const body = await fs.readFile(path.join(dir, name), 'utf8')
      for (const m of body.matchAll(banned)) offenders.push(`${name}: ${m[0]}`)
    }
    expect(offenders).toEqual([])
  })
})

// DPR-145: each telemetry plane gets its own sample surface. The lookup used to
// send every /planes/<plane> route to the plane index, so four navigation
// destinations rendered one page — on a hosted tour, four links that look broken.
describe('the demo tour has a page per plane', () => {
  it('gives each plane its own distinct surface', async () => {
    const { demoPageForPath } = await import('../demo/demoPages')
    const index = demoPageForPath('/planes')
    const planes = ['synthetic', 'bgp', 'flow', 'device', 'ebpf']
    const titles = new Set<string>()
    for (const plane of planes) {
      const page = demoPageForPath(`/planes/${plane}`)
      expect(page.path).toBe(`/planes/${plane}`)
      expect(page.title).not.toBe(index.title)
      titles.add(page.title)
    }
    // Distinct from each other too, not just from the index.
    expect(titles.size).toBe(planes.length)
  })

  it('still falls back for a plane that does not exist yet', async () => {
    const { demoPageForPath } = await import('../demo/demoPages')
    expect(demoPageForPath('/planes/not-a-plane').title).toBe(demoPageForPath('/dashboards').title)
  })
})
