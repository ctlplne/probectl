// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { samplePath } from './pathFixture'

const agentID = '0961176d-13bf-4dc4-9be7-5468c4882b59'
const agent = `agent:${agentID}`
const foreign = 'agent:33333333-3333-4333-8333-333333333333'
// The agent's newest round is the latest thing on the graph, to the
// microsecond: a link pins the graph there, exactly as written.
const agentRoundAt = '2026-06-04T12:00:00.123456Z'

const rounds: Record<string, { id: string; observed_at: string }[]> = {
  control_plane: [
    { id: 'cp-round-2', observed_at: '2026-06-04T11:59:00Z' },
    { id: 'cp-round-1', observed_at: '2026-06-04T11:00:00Z' },
  ],
  [agent]: [{ id: 'paris-round-9', observed_at: agentRoundAt }],
}

function stubPathAPI() {
  const base = defaultFetch()
  const overlayAt: (string | null)[] = []
  const pathReads: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'https://probectl.invalid')
      const p = pathOf(input)
      const vantage = url.searchParams.get('vantage') ?? 'control_plane'
      if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
        return jsonResponse({
          items: [
            {
              id: 't1',
              name: 'shop',
              type: 'icmp',
              target: '9.9.9.9',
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
              vantage: agent,
              label: 'Agent edge-paris',
              agent_id: agentID,
              agent_name: 'edge-paris',
            },
          ],
        })
      if (p === '/v1/tests/t1/path') {
        pathReads.push(vantage)
        if (!(vantage in rounds))
          return jsonResponse({ error: { code: 'not_found', message: 'agent not found' } }, 404)
        return jsonResponse({ ...samplePath, vantage })
      }
      if (p === '/v1/tests/t1/path/history') {
        const ids = url.searchParams.getAll('round_id')
        const items = (rounds[vantage] ?? [])
          .filter((round) => ids.length === 0 || ids.includes(round.id))
          .map((round) => ({ ...round, path: { ...samplePath, vantage } }))
        return jsonResponse({ items })
      }
      if (p === '/v1/tests/t1/path/overlay') {
        overlayAt.push(url.searchParams.get('at'))
        return jsonResponse({
          test_id: 't1',
          target: '9.9.9.9',
          truncated: false,
          items: [
            {
              vantage: 'control_plane',
              label: 'Control plane',
              round_id: 'cp-round-2',
              observed_at: rounds.control_plane[0].observed_at,
              path: samplePath,
            },
            {
              vantage: agent,
              label: 'Agent edge-paris',
              agent_id: agentID,
              agent_name: 'edge-paris',
              round_id: 'paris-round-9',
              observed_at: agentRoundAt,
              path: { ...samplePath, vantage: agent },
            },
          ],
        })
      }
      return base(input, init)
    }),
  )
  return { overlayAt, pathReads }
}

function stubClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined)
  Object.defineProperty(window.navigator, 'clipboard', {
    configurable: true,
    value: { writeText },
  })
  return writeText
}

function controls() {
  return within(screen.getByRole('group', { name: 'Path view controls' }))
}

/** The page path of a copied link (the router here has no /ui basename). */
function inApp(copied: string) {
  const url = new URL(copied)
  expect(url.pathname).toBe('/ui/path')
  return `/path${url.search}`
}

const me = { me: { permissions: ['test.read'] } }

describe('path share link', () => {
  test('a copied link opens the same view: options, shown vantage and the rounds on screen', async () => {
    const user = userEvent.setup()
    const writeText = stubClipboard()
    stubPathAPI()
    renderApp('/path', me)
    await screen.findByRole('group', { name: /network path to 9\.9\.9\.9 from 2 vantages/i })

    await user.selectOptions(controls().getByLabelText('Show'), agent)
    await user.selectOptions(controls().getByLabelText('Delay'), 'avg')
    await user.clear(controls().getByLabelText('Loss ≥ (%)'))
    await user.type(controls().getByLabelText('Loss ≥ (%)'), '10')
    await user.clear(controls().getByLabelText('Delay ≥ (ms)'))
    await user.type(controls().getByLabelText('Delay ≥ (ms)'), '50')
    await user.type(controls().getByLabelText('Highlight'), '10.0.0.2')
    await user.click(controls().getByRole('button', { name: 'Group by network' }))
    await user.click(controls().getByRole('button', { name: 'Zoom in' }))
    await user.click(controls().getByRole('button', { name: 'Copy link' }))

    await waitFor(() => expect(writeText).toHaveBeenCalledOnce())
    expect(await controls().findByRole('button', { name: 'Link copied' })).toBeInTheDocument()
    const copied = String(writeText.mock.calls[0][0])
    const link = new URL(copied).searchParams
    expect(link.get('path_show')).toBe(agent)
    expect(link.get('path_metric')).toBe('avg')
    expect(link.get('path_loss')).toBe('10')
    expect(link.get('path_delay')).toBe('50')
    expect(link.get('path_highlight')).toBe('10.0.0.2')
    expect(link.get('path_group')).toBe('1')
    expect(link.get('path_zoom')).toBe('1')
    // Opened later, the graph shows the rounds on screen now, not newer ones.
    expect(link.get('path_at')).toBe(agentRoundAt)
    expect(link.getAll('ctx_filter')).toEqual(
      expect.arrayContaining(['path_test:t1', 'path_round:cp-round-2']),
    )
    expect(copied).not.toMatch(/tenant/i)

    cleanup()
    const reopened = stubPathAPI()
    renderApp(inApp(copied), me)
    await screen.findByRole('group', { name: /network path to 9\.9\.9\.9 from 1 vantage\b/i })
    expect(controls().getByLabelText('Show')).toHaveValue(agent)
    expect(controls().getByLabelText('Delay')).toHaveValue('avg')
    expect(controls().getByLabelText('Loss ≥ (%)')).toHaveValue(10)
    expect(controls().getByLabelText('Delay ≥ (ms)')).toHaveValue(50)
    expect(controls().getByLabelText('Highlight')).toHaveValue('10.0.0.2')
    expect(controls().getByRole('button', { name: 'Group by network' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(screen.getByText(/^Zoom 140%\./)).toBeInTheDocument()
    expect(reopened.overlayAt).toContain(agentRoundAt)
  })

  test("a link copied from an agent's vantage keeps the vantage and the agent's round", async () => {
    const user = userEvent.setup()
    const writeText = stubClipboard()
    stubPathAPI()
    renderApp('/path', me)
    const from = await screen.findByLabelText('Traced from')
    await within(from).findByRole('option', { name: 'Agent edge-paris' })
    await user.selectOptions(from, agent)
    expect(
      await screen.findByText('Traced from agent edge-paris, the route its probes take'),
    ).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: /copy stable path link/i }))
    await waitFor(() => expect(writeText).toHaveBeenCalledOnce())
    const copied = String(writeText.mock.calls[0][0])
    expect(new URL(copied).searchParams.get('path_vantage')).toBe(agent)
    expect(new URL(copied).searchParams.getAll('ctx_filter')).toContain('path_round:paris-round-9')

    cleanup()
    const again = stubClipboard()
    const reopened = stubPathAPI()
    renderApp(inApp(copied), me)
    expect(
      await screen.findByText('Traced from agent edge-paris, the route its probes take'),
    ).toBeInTheDocument()
    expect(screen.getByLabelText('Traced from')).toHaveValue(agent)
    expect(reopened.pathReads).not.toContain('control_plane')
    // The agent's round is still the one selected: copying again keeps it.
    await user.click(await screen.findByRole('button', { name: /copy stable path link/i }))
    await waitFor(() => expect(again).toHaveBeenCalledOnce())
    expect(new URL(String(again.mock.calls[0][0])).searchParams.getAll('ctx_filter')).toContain(
      'path_round:paris-round-9',
    )
  })

  test('a link with another tenant’s agent or malformed options opens the default view', async () => {
    const user = userEvent.setup()
    const writeText = stubClipboard()
    stubPathAPI()
    const junk = new URLSearchParams({
      path_vantage: foreign,
      path_show: foreign,
      path_metric: 'median',
      path_loss: 'abc',
      path_zoom: '99',
      path_at: 'yesterday',
    })
    renderApp(`/path?${junk}`, me)
    await screen.findByRole('group', { name: /network path to 9\.9\.9\.9 from 2 vantages/i })
    await waitFor(() => expect(screen.getByLabelText('Traced from')).toHaveValue('control_plane'))
    expect(
      await screen.findByText('Traced from the control plane, not from an agent'),
    ).toBeInTheDocument()
    expect(controls().getByLabelText('Show')).toHaveValue('all')
    expect(controls().getByLabelText('Delay')).toHaveValue('min')
    expect(controls().getByLabelText('Loss ≥ (%)')).toHaveValue(5)
    expect(screen.getByText(/^Fitted to width\./)).toBeInTheDocument()

    await user.click(controls().getByRole('button', { name: 'Copy link' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledOnce())
    const link = new URL(String(writeText.mock.calls[0][0])).searchParams
    for (const key of ['path_vantage', 'path_show', 'path_metric', 'path_loss', 'path_zoom'])
      expect(link.has(key)).toBe(false)
    expect(String(writeText.mock.calls[0][0])).not.toContain('33333333')
  })

  test('a link opens the chosen panel or the traceroute text', async () => {
    stubPathAPI()
    renderApp('/path?path_text=1', me)
    expect(
      await screen.findByRole('generic', { name: 'Traceroute text for each vantage' }),
    ).toHaveTextContent('9.9.9.9')
    expect(controls().getByRole('button', { name: 'Text' })).toHaveAttribute('aria-pressed', 'true')

    cleanup()
    stubPathAPI()
    renderApp('/path?path_panel=profile', me)
    expect(await screen.findByRole('button', { name: 'Latency profile' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(screen.queryByRole('group', { name: 'Path view controls' })).toBeNull()
  })
})
