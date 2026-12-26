// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { Locale } from '../i18n/messages'
import { messages } from './allMessages'

describe('Targets & Tests (live /v1/tests CRUD)', () => {
  test('filters native cross-plane debt and preserves explicit unknowns', async () => {
    const user = userEvent.setup()
    renderApp('/targets')

    const debtMap = await screen.findByRole('table', {
      name: 'What each kind of measurement last saw',
    })
    expect(within(debtMap).getByText('Old')).toBeInTheDocument()
    expect(within(debtMap).getByText('Not known')).toBeInTheDocument()
    expect(within(debtMap).getByText('Never')).toBeInTheDocument()
    expect(screen.getByText('Routes: not set up')).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Measured by'), 'routing')
    expect(within(debtMap).getByText('Not known')).toBeInTheDocument()
    expect(within(debtMap).queryByText('Old')).not.toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Seen'), 'unknown')
    const pivot = within(debtMap).getByRole('button', { name: 'Open the map' })
    await user.click(pivot)
    expect(await screen.findByRole('heading', { name: 'Topology' })).toBeInTheDocument()
  })

  test('does not present an unwired empty debt response as healthy', async () => {
    const fallback = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) !== '/v1/coverage/debt') return fallback(input, init)
        return jsonResponse({
          items: [],
          producers: [],
          as_of: '2026-07-27T12:00:00Z',
          stale_after_seconds: 900,
          entity_limit: 500,
          candidate_limit: 5000,
          candidates_truncated: false,
          results_truncated: false,
          entities_truncated: false,
          topology_truncated: false,
          partial_reasons: ['topology evidence store is not wired'],
        })
      }),
    )

    renderApp('/targets')
    expect(
      await screen.findByText(/incomplete: topology evidence store is not wired/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/an empty list does not mean that everything is watched/i),
    ).toBeInTheDocument()
  })

  // It said "Traffic: nothing seen yet" next to gigabytes of traffic: it had looked at the map only.
  test('says what it counts of each kind of measurement', async () => {
    const fallback = globalThis.fetch
    const producer = (plane: string, status: string, evidence_count: number) => ({
      plane,
      status,
      evidence_count,
      registered_count: 1,
      runtime_running: true,
    })
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
        pathOf(input) === '/v1/coverage/debt'
          ? jsonResponse({
              items: [],
              producers: [
                producer('synthetic', 'observed', 7),
                producer('path', 'observed', 3),
                producer('flow', 'idle', 0),
              ],
              as_of: '2026-07-27T12:00:00Z',
              stale_after_seconds: 900,
              partial_reasons: [],
            })
          : fallback(input, init),
      ),
    )
    renderApp('/targets')
    expect(
      await screen.findByText(
        /Tests: seen \(7\), Paths: 3 on the map, Traffic: set up, nothing on the map yet/,
      ),
    ).toBeInTheDocument()
  })

  test('renders and filters honest owned-vantage states without mutating', async () => {
    const user = userEvent.setup()
    const tests = [
      {
        id: 't1',
        name: 'edge-dns',
        type: 'dns',
        target: '1.1.1.1',
        interval_seconds: 60,
        timeout_seconds: 3,
        params: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
      {
        id: 't2',
        name: 'apac-api',
        type: 'http',
        target: 'https://api.example',
        interval_seconds: 60,
        timeout_seconds: 3,
        params: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
      {
        id: 't3',
        name: 'edge-dns',
        type: 'dns',
        target: '9.9.9.9',
        interval_seconds: 60,
        timeout_seconds: 3,
        params: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
      {
        id: 't4',
        name: 'legacy-tcp',
        type: 'tcp',
        target: 'db.internal:5432',
        interval_seconds: 60,
        timeout_seconds: 3,
        params: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
    ]
    const coverage = [
      {
        test_id: 't1',
        test_name: 'edge-dns',
        region: 'eu-west',
        site: 'dub-1',
        agent_readiness: 'ready',
        agent_count: 1,
        ready_agent_count: 1,
        probe_family: 'dns',
        target: '1.1.1.1',
        last_evidence_at: '2026-07-26T11:59:00Z',
        independent_vantage_count: 1,
        stale_after_seconds: 300,
        status: 'non_redundant',
        execution_cadence: {
          state: 'gaps_observed',
          reason: 'missed_rounds',
          attribution: 'exact_test_id',
          configured_interval_seconds: 60,
          window_seconds: 360,
          expected_rounds: 6,
          observed_rounds: 4,
          missed_rounds: 2,
          max_gap_seconds: 180,
          observed_agent_count: 1,
          history_complete: true,
          current_assignment_verified: false,
        },
        next_action: {
          kind: 'author_test',
          label: 'Test from another place',
          href: '/targets?create=test',
        },
      },
      {
        test_id: 't2',
        test_name: 'apac-api',
        region: 'ap-south',
        site: 'unlabeled',
        agent_readiness: 'unavailable',
        agent_count: 0,
        ready_agent_count: 0,
        probe_family: 'http',
        target: 'https://api.example',
        independent_vantage_count: 0,
        stale_after_seconds: 300,
        status: 'uncovered',
        execution_cadence: {
          state: 'never_observed',
          reason: 'no_exact_test_evidence',
          attribution: 'none',
          configured_interval_seconds: 60,
          window_seconds: 360,
          expected_rounds: 0,
          observed_rounds: 0,
          missed_rounds: 0,
          max_gap_seconds: 0,
          observed_agent_count: 0,
          history_complete: true,
          current_assignment_verified: false,
        },
        next_action: {
          kind: 'enroll_vantage',
          label: 'Add or restore an agent',
          href: '/admin',
        },
      },
      {
        test_id: 't3',
        test_name: 'edge-dns',
        region: 'us-east',
        site: 'iad-1',
        agent_readiness: 'ready',
        agent_count: 1,
        ready_agent_count: 1,
        probe_family: 'dns',
        target: '9.9.9.9',
        last_evidence_at: '2026-07-26T11:59:00Z',
        independent_vantage_count: 1,
        stale_after_seconds: 300,
        status: 'covered',
        execution_cadence: {
          state: 'on_cadence',
          reason: 'on_cadence',
          attribution: 'exact_test_id',
          configured_interval_seconds: 60,
          window_seconds: 360,
          expected_rounds: 6,
          observed_rounds: 6,
          missed_rounds: 0,
          max_gap_seconds: 60,
          observed_agent_count: 1,
          history_complete: true,
          current_assignment_verified: true,
        },
      },
      {
        test_id: 't4',
        test_name: 'legacy-tcp',
        region: 'us-east',
        site: 'iad-2',
        agent_readiness: 'degraded',
        agent_count: 1,
        ready_agent_count: 0,
        probe_family: 'tcp',
        target: 'db.internal:5432',
        independent_vantage_count: 0,
        stale_after_seconds: 300,
        status: 'stale',
        execution_cadence: {
          state: 'unknown',
          reason: 'legacy_schedule_metadata',
          attribution: 'none',
          configured_interval_seconds: 60,
          window_seconds: 360,
          expected_rounds: 0,
          observed_rounds: 2,
          missed_rounds: 0,
          max_gap_seconds: 0,
          observed_agent_count: 1,
          history_complete: false,
          current_assignment_verified: false,
        },
        next_action: {
          kind: 'enroll_vantage',
          label: 'Restore this vantage',
          href: '/admin',
        },
      },
    ]
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = pathOf(input)
        if (path === '/v1/tests') return jsonResponse({ items: tests })
        if (path.startsWith('/v1/tests/')) {
          const id = path.split('/').pop()
          const test = tests.find((item) => item.id === id)
          return test
            ? jsonResponse(test)
            : jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
        }
        if (path === '/v1/coverage/vantages')
          return jsonResponse({
            items: coverage,
            as_of: '2026-07-26T12:00:00Z',
            evidence_running: true,
            candidate_limit: 5000,
            truncated: false,
          })
        if (path === '/v1/ai/discover') return jsonResponse({ proposals: [] })
        return jsonResponse({ error: { code: 'x', message: 'no route' } }, 404)
      }),
    )

    renderApp('/targets', { me: { permissions: ['test.write'] } })
    const matrix = await screen.findByRole('table', { name: 'Places and the tests that they run' })
    expect(within(matrix).getByText('From one place only')).toBeInTheDocument()
    expect(within(matrix).getByText('Nobody looks')).toBeInTheDocument()
    expect(within(matrix).getAllByText('Never')).toHaveLength(2)
    expect(within(matrix).getByText('Rounds are missing')).toBeInTheDocument()
    expect(within(matrix).getByText('Never ran')).toBeInTheDocument()
    expect(within(matrix).getByText('Not known')).toBeInTheDocument()
    expect(
      within(matrix).getAllByText(/Whether the agent still has this test is not checked/),
    ).toHaveLength(3)
    expect(screen.getByText('1 not on time')).toBeInTheDocument()
    expect(
      within(matrix).getByRole('button', { name: 'See the test edge-dns (t1)' }),
    ).toBeInTheDocument()
    expect(
      within(matrix).getByRole('button', { name: 'See the test apac-api (t2)' }),
    ).toBeInTheDocument()
    expect(
      within(matrix).getByRole('button', { name: 'See the test legacy-tcp (t4)' }),
    ).toBeInTheDocument()
    expect(
      within(matrix).queryByRole('button', { name: 'See the test edge-dns (t3)' }),
    ).not.toBeInTheDocument()
    const mobileT1 = document.querySelector<HTMLElement>(
      '[data-coverage-mobile-record][data-test-id="t1"]',
    )
    const mobileT2 = document.querySelector<HTMLElement>(
      '[data-coverage-mobile-record][data-test-id="t2"]',
    )
    expect(mobileT1).not.toBeNull()
    expect(mobileT2).not.toBeNull()
    expect(mobileT1!.querySelector('[data-coverage-evidence] time')).toHaveAttribute(
      'datetime',
      '2026-07-26T11:59:00.000Z',
    )
    expect(within(mobileT1!).getByText('from 1 place')).toBeInTheDocument()
    expect(within(mobileT2!).getByText('Never')).toBeInTheDocument()
    expect(within(mobileT2!).getByText('from 0 places')).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Region'), 'ap-south')
    expect(within(matrix).getByText('apac-api')).toBeInTheDocument()
    expect(within(matrix).queryByText('edge-dns')).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Find a place or a test'), 'no matching vantage')
    expect(within(matrix).getByText('Nothing matches these filters')).toBeInTheDocument()
    await user.click(within(matrix).getByRole('button', { name: 'Clear filters' }))
    expect(within(matrix).getByText('apac-api')).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Looked at'), 'uncovered')
    expect(within(matrix).getByText('apac-api')).toBeInTheDocument()
    expect(within(matrix).queryByText('edge-dns')).not.toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Looked at'), 'all')
    await user.click(within(matrix).getByRole('button', { name: 'See the test edge-dns (t1)' }))
    const inventory = await screen.findByRole('table', { name: 'Synthetic tests' })
    await waitFor(() => expect(within(inventory).getAllByRole('row')).toHaveLength(2))
    expect(within(inventory).getByText('1.1.1.1')).toBeInTheDocument()
    expect(within(inventory).queryByText('9.9.9.9')).not.toBeInTheDocument()
    await user.click(within(inventory).getByRole('button', { name: 'Actions for edge-dns' }))
    expect(
      within(inventory).getByRole('menuitem', { name: 'Results for edge-dns' }),
    ).toBeInTheDocument()
    expect(
      within(inventory).getByRole('menuitem', { name: 'Copy as code: edge-dns' }),
    ).toBeInTheDocument()
    expect(
      within(inventory).getByRole('menuitem', { name: 'Path of edge-dns' }),
    ).toBeInTheDocument()
    await user.keyboard('{Escape}')

    const inventoryCard = document.querySelector<HTMLElement>('[data-targets-inventory]')
    if (!inventoryCard) throw new Error('missing the scoped test inventory card')
    await user.click(within(inventoryCard).getByRole('button', { name: /clear exact/i }))
    await user.selectOptions(within(inventoryCard).getByLabelText('Type'), 'dns')
    await user.selectOptions(within(inventoryCard).getByLabelText('State'), 'disabled')
    await user.type(within(inventoryCard).getByLabelText('Find', { exact: true }), 'missing')
    expect(within(inventory).getByText('No tests match these filters')).toBeInTheDocument()
    await user.click(within(inventory).getByRole('button', { name: 'Clear filters' }))
    expect(await within(inventory).findByText('9.9.9.9')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Test from another place' }))
    expect(await screen.findByRole('dialog', { name: /create test/i })).toBeInTheDocument()
  })

  test('fails closed when an exact-ID test lookup is unavailable', async () => {
    const fallback = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        if (path === '/v1/tests')
          return jsonResponse({
            items: [
              {
                id: 'visible-but-not-requested',
                name: 'same-human-name',
                type: 'dns',
                target: '192.0.2.10',
                interval_seconds: 60,
                timeout_seconds: 3,
                params: {},
                enabled: true,
                created_at: '',
                updated_at: '',
              },
            ],
          })
        if (path === '/v1/tests/missing-id')
          return jsonResponse({ error: { code: 'not_found', message: 'test not found' } }, 404)
        return fallback(input, init)
      }),
    )

    renderApp('/targets?test_id=missing-id')

    expect(
      await screen.findByText(/server did not return an authoritative tenant-scoped result/i),
    ).toBeInTheDocument()
    expect(screen.getByText(/test not found/i)).toBeInTheDocument()
    expect(screen.queryByRole('table', { name: 'Synthetic tests' })).not.toBeInTheDocument()
    expect(screen.queryByText('192.0.2.10')).not.toBeInTheDocument()
  })

  test.each([
    ['es', 'Faltan rondas', 'Al menos una ronda no tiene resultado'],
    ['ar', 'تنقص جولات', 'جولة واحدة على الأقل بلا نتيجة'],
    [
      'en-xa',
      messages['en-xa']['coverage.cadence.state.gapsObserved'],
      messages['en-xa']['coverage.cadence.reason.missedRounds'],
    ],
  ] as const)(
    'localizes the complete cadence receipt in %s without changing its exact-ID action',
    async (locale, stateLabel, reasonLabel) => {
      const fallback = defaultFetch()
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
          if (pathOf(input) !== '/v1/coverage/vantages') return fallback(input, init)
          return jsonResponse({
            items: [
              {
                test_id: 'localized-test',
                test_name: 'edge-dns',
                region: 'eu-west',
                site: 'dub-1',
                agent_readiness: 'ready',
                agent_count: 1,
                ready_agent_count: 1,
                probe_family: 'dns',
                target: '1.1.1.1',
                independent_vantage_count: 1,
                stale_after_seconds: 300,
                status: 'non_redundant',
                execution_cadence: {
                  state: 'gaps_observed',
                  reason: 'missed_rounds',
                  attribution: 'exact_test_id',
                  configured_interval_seconds: 60,
                  window_seconds: 360,
                  expected_rounds: 6,
                  observed_rounds: 4,
                  missed_rounds: 2,
                  max_gap_seconds: 180,
                  observed_agent_count: 1,
                  history_complete: true,
                  current_assignment_verified: false,
                },
                next_action: {
                  kind: 'author_test',
                  label: 'Test from another place',
                  href: '/targets?create=test',
                },
              },
            ],
            as_of: '2026-07-26T12:00:00Z',
            evidence_running: true,
            candidate_limit: 5000,
            truncated: false,
          })
        }),
      )

      renderApp('/targets', { locale })
      await screen.findAllByText(stateLabel)
      const receipt = document.querySelector<HTMLElement>('[data-cadence-receipt]')
      expect(receipt).not.toBeNull()
      expect(receipt).toHaveTextContent(reasonLabel)
      expect(receipt).toHaveTextContent(
        messages[locale as Locale]['coverage.cadence.assignmentCaveat'],
      )
      expect(
        within(receipt!).getByRole('button', {
          name: messages[locale as Locale]['coverage.cadence.inspectTest']
            .replace('{name}', 'edge-dns')
            .replace('{id}', 'localized-test'),
        }),
      ).toBeInTheDocument()

      if (locale === 'ar') expect(document.documentElement).toHaveAttribute('dir', 'rtl')
      if (locale === 'en-xa') {
        expect(receipt).not.toHaveTextContent('Rounds are missing')
        expect(receipt).not.toHaveTextContent('One or more configured rounds')
        expect(receipt).not.toHaveTextContent('largest gap')
        expect(receipt).not.toHaveTextContent('complete history')
        expect(receipt).not.toHaveTextContent('Current local assignment')
        expect(receipt).not.toHaveTextContent('See the test')
      }
    },
  )

  test('makes every target mutation permission-aware for a read-only identity', async () => {
    const base = defaultFetch()
    const requests: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        requests.push(pathOf(input))
        return base(input, init)
      }),
    )

    renderApp('/targets', {
      me: { permissions: ['agent.read', 'test.read'] },
    })

    const inventory = await screen.findByRole('table', { name: 'Synthetic tests' })
    expect(screen.getAllByRole('button', { name: 'New test' })).not.toHaveLength(0)
    for (const button of screen.getAllByRole('button', { name: 'New test' })) {
      expect(button).toBeDisabled()
    }
    await userEvent.click(within(inventory).getByRole('button', { name: 'Actions for edge-dns' }))
    expect(within(inventory).getByRole('menuitem', { name: 'Delete edge-dns' })).toBeDisabled()
    await userEvent.keyboard('{Escape}')
    expect(screen.getByLabelText('View name')).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save view' })).toBeDisabled()
    expect(screen.getByRole('heading', { name: 'Read-only access' })).toBeInTheDocument()
    expect(screen.getAllByText(/requires test.write permission/i)).not.toHaveLength(0)
    expect(screen.queryByText('Could not load suggestions.')).not.toBeInTheDocument()
    expect(requests).not.toContain('/v1/ai/discover')
  })

  test('lists, creates, and deletes tests through the UI', async () => {
    const user = userEvent.setup()
    let tests = [
      {
        id: 't1',
        name: 'edge-dns',
        type: 'dns',
        target: '1.1.1.1',
        interval_seconds: 30,
        timeout_seconds: 3,
        params: {},
        enabled: true,
        created_at: '',
        updated_at: '',
      },
    ]
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      const method = init?.method ?? 'GET'
      if (path === '/v1/tests' && method === 'GET') return jsonResponse({ items: tests })
      if (path === '/v1/tests' && method === 'POST') {
        const body = JSON.parse(String(init?.body))
        const created = {
          ...body,
          id: 'new',
          params: body.params ?? {},
          created_at: '',
          updated_at: '',
        }
        tests = [created, ...tests]
        return jsonResponse(created, 201)
      }
      if (/\/v1\/tests\/.+/.test(path) && method === 'DELETE') {
        const id = path.split('/').pop()
        tests = tests.filter((t) => t.id !== id)
        return new Response(null, { status: 204 })
      }
      return jsonResponse({ error: { code: 'x', message: 'no route' } }, 404)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderApp('/targets', { me: { permissions: ['test.write', 'ai.query'] } })
    const testTable = await screen.findByRole('table', { name: 'Synthetic tests' })
    expect(within(testTable).getByText('edge-dns')).toBeInTheDocument()
    const mobileInventory = document.querySelector<HTMLElement>('[data-targets-mobile-list]')
    const mobileTest = document.querySelector<HTMLElement>(
      '[data-targets-mobile-record][data-test-id="t1"]',
    )
    expect(mobileInventory).not.toBeNull()
    expect(mobileTest).not.toBeNull()
    expect(mobileTest).toHaveTextContent('edge-dns')
    expect(mobileTest).toHaveTextContent('1.1.1.1')
    expect(mobileTest).toHaveTextContent('30s')
    expect(mobileTest).toHaveTextContent('No results yet')
    expect(
      within(mobileTest!).getByRole('button', { name: 'Actions for edge-dns', hidden: true }),
    ).toBeInTheDocument()
    const testsHeading = screen.getByRole('heading', { name: /^tests$/i })
    const authoringHeading = screen.getByRole('heading', { name: /author with ai/i })
    expect(
      testsHeading.compareDocumentPosition(authoringHeading) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).not.toBe(0)
    expect(screen.queryByText('Demo data')).not.toBeInTheDocument()
    expect(screen.queryByText(/Avg RTT \(24h\)/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/Packet loss \(24h\)/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/^sample$/i)).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /new test/i }))
    const dialog = await screen.findByRole('dialog', { name: /create test/i })
    await user.type(within(dialog).getByLabelText('Name'), 'my-test')
    expect(
      within(dialog).getByRole('option', { name: /several web requests in a row/i }),
    ).toBeInTheDocument()
    expect(
      within(dialog).getByRole('option', { name: /open a page in a real browser/i }),
    ).toBeInTheDocument()
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'browser-rendered')
    await user.type(within(dialog).getByLabelText('Target'), 'https://shop.example/login')
    await user.click(within(dialog).getByRole('button', { name: /^create$/i }))

    // The new row appears (list invalidated + refetched). Assert via its delete
    // action, which is unique to the row (the success toast also says "my-test").
    await within(testTable).findByRole('button', { name: /actions for my-test/i })

    const postCall = fetchMock.mock.calls.find(
      ([url, init]) => pathOf(url) === '/v1/tests' && init?.method === 'POST',
    )
    expect(postCall).toBeTruthy()
    const posted = JSON.parse(String((postCall![1] as RequestInit).body))
    expect(posted.name).toBe('my-test')
    expect(posted.type).toBe('browser')
    expect(posted.target).toBe('https://shop.example/login')
    expect(posted.timeout_seconds).toBe(60)
    expect(posted.params.browser_driver).toBe('browser')
    const script = JSON.parse(posted.params.script)
    expect(script.start_url).toBe('https://shop.example/login')
    expect(script.steps.map((step: { action: string }) => step.action)).toEqual([
      'goto',
      'assert_status',
    ])

    // Its results open by themselves, so that the first one can be watched.
    const results = await screen.findByRole('dialog', { name: /my-test — latest results/ })
    await user.click(within(results).getByRole('button', { name: /close/i }))

    await user.click(within(testTable).getByRole('button', { name: /actions for my-test/i }))
    await user.click(within(testTable).getByRole('menuitem', { name: /delete my-test/i }))
    // WEB-21/G8: the row only opens the gate; the delete fires from the dialog.
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: /delete test/i }),
    )
    await waitFor(() =>
      expect(
        within(testTable).queryByRole('button', { name: /actions for my-test/i }),
      ).not.toBeInTheDocument(),
    )
  })

  test('keeps the reason a target was refused beside the target until it changes', async () => {
    const user = userEvent.setup()
    const reason = 'the target must be one host name or IP address; "hq to dc" contains a space'
    const base = defaultFetch()
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) =>
      pathOf(input) === '/v1/tests' && init?.method === 'POST'
        ? Promise.resolve(jsonResponse({ error: { code: 'validation', message: reason } }, 422))
        : base(input, init),
    )
    renderApp('/targets', { me: { permissions: ['test.read', 'test.write'] } })
    await user.click(await screen.findByRole('button', { name: /new test/i }))
    const dialog = await screen.findByRole('dialog', { name: /create test/i })
    await user.type(within(dialog).getByLabelText('Name'), 'hq-to-dc')
    const target = within(dialog).getByLabelText('Target')
    await user.type(target, 'hq to dc')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))

    expect(await within(dialog).findByText(reason)).toBeInTheDocument()
    expect(target).toHaveAccessibleDescription(reason)
    expect(screen.queryByText('Create failed')).not.toBeInTheDocument()
    await user.type(target, '.example')
    expect(within(dialog).queryByText(reason)).not.toBeInTheDocument()
  })

  test('creates a private-target test only with the audited override permission', async () => {
    const user = userEvent.setup()
    const posted: Record<string, unknown>[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        const method = init?.method ?? 'GET'
        if (path === '/v1/tests' && method === 'GET') return jsonResponse({ items: [] })
        if (path === '/v1/tests' && method === 'POST') {
          const body = JSON.parse(String(init?.body))
          posted.push(body)
          return jsonResponse({ ...body, id: 'new', created_at: '', updated_at: '' }, 201)
        }
        return jsonResponse({ error: { code: 'x', message: 'no route' } }, 404)
      }),
    )
    const allowLabel = messages.en['onboarding.test.allowPrivate']

    // Without test.allow_private the override is not offered.
    const first = renderApp('/targets', { me: { permissions: ['test.write'] } })
    await user.click((await screen.findAllByRole('button', { name: /new test/i }))[0])
    let dialog = await screen.findByRole('dialog', { name: /create test/i })
    expect(within(dialog).queryByRole('checkbox', { name: allowLabel })).toBeNull()
    first.unmount()

    renderApp('/targets', { me: { permissions: ['test.write', 'test.allow_private'] } })
    await user.click((await screen.findAllByRole('button', { name: /new test/i }))[0])
    dialog = await screen.findByRole('dialog', { name: /create test/i })
    const allow = within(dialog).getByRole('checkbox', { name: allowLabel })
    expect(allow).not.toBeChecked()
    await user.type(within(dialog).getByLabelText('Name'), 'db-port')
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'tcp')
    await user.type(within(dialog).getByLabelText('Target'), '127.0.0.1:5432')
    await user.click(allow)
    await user.click(within(dialog).getByRole('button', { name: /^create$/i }))
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({
      name: 'db-port',
      type: 'tcp',
      target: '127.0.0.1:5432',
      params: { allow_private_targets: 'true' },
    })
  })

  test('loads additional backend cursor pages', async () => {
    const user = userEvent.setup()
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://t.invalid')
      const method = init?.method ?? 'GET'
      if (url.pathname === '/v1/tests' && method === 'GET') {
        const after = url.searchParams.get('after')
        if (!after) {
          return jsonResponse({
            items: [
              {
                id: 't1',
                name: 'first-page',
                type: 'dns',
                target: '1.1.1.1',
                interval_seconds: 30,
                timeout_seconds: 3,
                params: {},
                enabled: true,
                created_at: '',
                updated_at: '',
              },
            ],
            next_cursor: 'cursor-2',
          })
        }
        if (after === 'cursor-2') {
          return jsonResponse({
            items: [
              {
                id: 't2',
                name: 'second-page',
                type: 'icmp',
                target: '9.9.9.9',
                interval_seconds: 60,
                timeout_seconds: 3,
                params: {},
                enabled: true,
                created_at: '',
                updated_at: '',
              },
            ],
          })
        }
      }
      return jsonResponse({ error: { code: 'x', message: 'no route' } }, 404)
    })
    vi.stubGlobal('fetch', fetchMock)

    renderApp('/targets')
    const testTable = await screen.findByRole('table', { name: 'Synthetic tests' })
    expect(within(testTable).getByText('first-page')).toBeInTheDocument()
    expect(within(testTable).queryByText('second-page')).toBeNull()

    await user.click(screen.getByRole('button', { name: /load more tests/i }))

    await waitFor(() => expect(within(testTable).getByText('second-page')).toBeInTheDocument())
    expect(
      fetchMock.mock.calls.some(([input]) => {
        const url = new URL(String(input), 'http://t.invalid')
        return url.pathname === '/v1/tests' && url.searchParams.get('after') === 'cursor-2'
      }),
    ).toBe(true)
  })

  test('shows an error state when the API fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => jsonResponse({ error: { code: 'internal', message: 'boom' } }, 500)),
    )
    renderApp('/targets')
    expect(await screen.findByText(/boom/i, {}, { timeout: 4000 })).toBeInTheDocument()
  })

  test('retries scoped coverage and registry reads before offering test authoring', async () => {
    const user = userEvent.setup()
    const fallback = defaultFetch()
    let inventoryReady = false
    let coverageReady = false
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = pathOf(input)
        if (path === '/v1/tests') {
          return inventoryReady
            ? jsonResponse({ items: [] })
            : jsonResponse({ error: { message: 'Registry unavailable' } }, 503)
        }
        if (path === '/v1/coverage/vantages') {
          return coverageReady
            ? jsonResponse({
                items: [],
                as_of: '2026-10-01T00:00:00Z',
                evidence_running: true,
                candidate_limit: 5000,
                truncated: false,
              })
            : jsonResponse({ error: { message: 'Coverage unavailable' } }, 503)
        }
        return fallback(input, init)
      }),
    )
    renderApp('/targets', { me: { permissions: ['test.write'] } })
    const retryInventory = await screen.findByRole('button', {
      name: 'Retry tenant-scoped request',
    })
    const retryCoverage = await screen.findByRole('button', { name: 'Retry coverage query' })
    inventoryReady = true
    coverageReady = true
    await user.click(retryInventory)
    await user.click(retryCoverage)
    expect(await screen.findAllByText(/tenant has no test definitions/i)).not.toHaveLength(0)
    await screen.findByText(/no test is switched on yet/i)
    const coverage = document.querySelector<HTMLElement>('[data-targets-coverage]')
    const inventory = document.querySelector<HTMLElement>('[data-targets-inventory]')
    if (!coverage || !inventory) throw new Error('missing scoped coverage or inventory card')
    await user.click(within(coverage).getByRole('button', { name: 'New test' }))
    const dialog = await screen.findByRole('dialog', { name: /create test/i })
    await user.click(within(dialog).getByRole('button', { name: 'Close dialog' }))
    const table = within(inventory).getByRole('table', { name: 'Synthetic tests' })
    await user.click(within(table).getByRole('button', { name: 'New test' }))
    expect(await screen.findByRole('dialog', { name: /create test/i })).toBeInTheDocument()
  })
})
