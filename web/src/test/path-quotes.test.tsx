// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import type { HopNode, Path, PathOverlayItem } from '../api/paths'
import { dscpWords, mtuLimitWords, mtuResultWords, quoteFindings } from '../viz/pathQuotes'

const TARGET = '10.250.2.2'
const EF_TOS = 46 << 2

function hop(ip: string, quote?: { tos?: number; source?: string }): HopNode {
  return {
    ip,
    sent: 6,
    received: 6,
    loss_ratio: 0,
    rtt_min_ms: 0.2,
    rtt_avg_ms: 0.4,
    rtt_max_ms: 1.2,
    ...(quote?.tos !== undefined ? { quoted_tos: quote.tos } : {}),
    ...(quote?.source ? { quoted_source: quote.source } : {}),
  }
}

// The route the privileged namespace test traces (internal/path,
// TestRunRawMultiHop "quotes"): r1 got the probes as sent; r2 got them
// re-marked to DSCP 0 and translated to r1's address; the r2-target link
// carries 1400 bytes.
function labRoute(extra: Partial<Path> = {}): Path {
  const hops = [
    hop('10.250.0.1', { tos: EF_TOS, source: '10.250.0.2' }),
    hop('10.250.1.2', { tos: 0, source: '10.250.1.1' }),
    hop(TARGET),
  ]
  return {
    target: TARGET,
    target_ip: TARGET,
    mode: 'icmp',
    max_hops: 30,
    trace_count: 2,
    destination_reached: true,
    vantage: 'control_plane',
    hops: hops.map((node, i) => ({ ttl: i + 1, nodes: [node] })),
    links: hops.slice(0, -1).map((node, i) => ({ ttl: i + 1, from: node.ip, to: hops[i + 1].ip })),
    probe_dscp: 46,
    mtu: { bytes: 1400, reached: true, drops: [{ ip: '10.250.1.2', mtu: 1400 }] },
    ...extra,
  }
}

function item(path: Path, vantage = 'control_plane'): PathOverlayItem {
  return { vantage, label: vantage, round_id: 'r1', observed_at: '2026-12-20T09:00:00Z', path }
}

describe('what the routers quote and the path-MTU probe', () => {
  test('names the first re-mark, the translation and the narrow link, at the hops they happen', () => {
    expect(quoteFindings([item(labRoute())])).toEqual({
      remarks: [
        { vantage: 'control_plane', sent: 46, seen: 0, from: '10.250.0.1', at: '10.250.1.2' },
      ],
      translations: [
        {
          vantage: 'control_plane',
          original: '10.250.0.2',
          translated: '10.250.1.1',
          from: '10.250.0.1',
          at: '10.250.1.2',
        },
      ],
      limits: [{ vantage: 'control_plane', router: '10.250.1.2', mtu: 1400 }],
      results: [{ vantage: 'control_plane', bytes: 1400, reached: true }],
    })
  })

  test('claims nothing when every quote agrees, or without the DSCP the probes left with', () => {
    const steady = labRoute({ mtu: { bytes: 1500, reached: true } })
    steady.hops[1].nodes[0] = hop('10.250.1.2', { tos: EF_TOS, source: '10.250.0.2' })
    expect(quoteFindings([item(steady)])).toEqual({
      remarks: [],
      translations: [],
      limits: [],
      results: [{ vantage: 'control_plane', bytes: 1500, reached: true }],
    })
    // Without probe_dscp (a datagram-socket trace) a quote is not judged.
    const unmarked = labRoute()
    delete unmarked.probe_dscp
    expect(quoteFindings([item(unmarked)]).remarks).toEqual([])
    // A change only an ECN bit makes is no re-mark.
    const ecn = labRoute()
    ecn.hops[1].nodes[0] = hop('10.250.1.2', { tos: EF_TOS | 1, source: '10.250.0.2' })
    expect(quoteFindings([item(ecn)]).remarks).toEqual([])
  })

  test('an equal-cost sibling at the same hop is never named as the earlier hop', () => {
    const ecmp = labRoute()
    // Two responders at TTL 1: one quotes EF, its sibling already 0.
    ecmp.hops[0].nodes = [
      hop('10.250.0.9', { tos: 0, source: '10.250.0.2' }),
      hop('10.250.0.1', { tos: EF_TOS, source: '10.250.0.2' }),
    ]
    const [remark] = quoteFindings([item(ecmp)]).remarks
    expect(remark).toEqual({ vantage: 'control_plane', sent: 46, seen: 0, at: '10.250.0.9' })
  })

  test('says what the MTU results mean, including the unclear ones', () => {
    expect(dscpWords(46)).toBe('EF (46)')
    expect(dscpWords(5)).toBe('5')
    expect(mtuResultWords({ vantage: 'v', bytes: 1500, reached: true }, 'A')).toBeUndefined()
    expect(mtuResultWords({ vantage: 'v', bytes: 1400, reached: true }, 'A')).toBe(
      'Path MTU from A: 1400 bytes.',
    )
    expect(mtuResultWords({ vantage: 'v', bytes: 1450, reached: true, link: 1450 }, 'A')).toBe(
      'Path MTU from A: 1450 bytes, the MTU of its own link.',
    )
    expect(mtuResultWords({ vantage: 'v', bytes: 0, reached: false }, 'A')).toMatch(
      /No Don't-Fragment probe from A got through.*an MTU black hole, or a filter on large packets/,
    )
    expect(mtuLimitWords({ vantage: 'v', router: '192.0.2.7', mtu: 0 }, 'A')).toBe(
      'MTU: 192.0.2.7 refused a probe from A as too big for its next link, without saying how big a packet that link carries.',
    )
  })

  test('the page marks them on the graph, in the details and under Where it breaks', async () => {
    const user = userEvent.setup()
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const p = pathOf(input)
        if (p === '/v1/tests' && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({
            items: [
              {
                id: 't1',
                name: 'voice',
                type: 'icmp',
                target: TARGET,
                interval_seconds: 60,
                enabled: true,
              },
            ],
          })
        if (p === '/v1/tests/t1/path') return jsonResponse(labRoute())
        if (p === '/v1/tests/t1/path/history') return jsonResponse({ items: [] })
        if (p === '/v1/tests/t1/path/overlay')
          return jsonResponse({
            test_id: 't1',
            target: TARGET,
            truncated: false,
            items: [{ ...item(labRoute()), label: 'Control plane' }],
          })
        return base(input, init)
      }),
    )
    const { container } = renderApp('/path', { me: { permissions: ['test.read'] } })
    const graph = await screen.findByRole('group', { name: /network path to 10\.250\.2\.2/i })

    const breaks = screen.getByRole('region', { name: 'Where it breaks' })
    expect(breaks).toHaveTextContent(
      'DSCP re-marked: the probes from Control plane left as EF (46); 10.250.0.1 still received EF (46), and 10.250.1.2 received CS0 (0).',
    )
    expect(breaks).toHaveTextContent(
      'NAT: between 10.250.0.1 and 10.250.1.2, the probes from Control plane were translated from 10.250.0.2 to 10.250.1.1.',
    )
    expect(breaks).toHaveTextContent(
      'MTU: 10.250.1.2 forwards at most 1400 bytes on its next link (it refused a larger probe from Control plane with "fragmentation needed").',
    )
    expect(breaks).toHaveTextContent('Path MTU from Control plane: 1400 bytes.')

    // The link into r2 carries both marks, the link out of it the MTU.
    const pills = [...container.querySelectorAll('svg text')].map((t) => t.textContent)
    expect(pills).toContain('DSCP · NAT')
    expect(pills).toContain('MTU 1400')
    const legend = within(screen.getByRole('list', { name: 'Legend' }))
    expect(
      legend.getByText("“DSCP” on a link: the probes' marking changed there"),
    ).toBeInTheDocument()
    expect(
      legend.getByText("“NAT” on a link: the probes' source address changed there"),
    ).toBeInTheDocument()
    expect(legend.getByText('“MTU” on a link: the largest packet it carries')).toBeInTheDocument()

    const r2 = within(graph).getByRole('button', {
      name: /hop 10\.250\.1\.2.*DSCP re-marked before here: EF \(46\) became CS0 \(0\).*source address translated before here, to 10\.250\.1\.1.*its next link carries at most 1400 bytes/i,
    })
    await user.click(r2)
    const details = within(screen.getByRole('region', { name: /selected hop/i }))
    expect(details.getByText('DSCP received').nextElementSibling).toHaveTextContent('CS0 (0)')
    expect(details.getByText('Source received').nextElementSibling).toHaveTextContent('10.250.1.1')
  })
})
