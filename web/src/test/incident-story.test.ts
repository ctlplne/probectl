// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import type { ChangeCandidate, Incident, Signal } from '../api/incidents'
import {
  announcementIn,
  readableTarget,
  routeHref,
  storyOf,
  trafficHref,
} from '../routes/incidentStory'

const at = (minute: number) => new Date(Date.UTC(2026, 0, 1, 10, minute)).toISOString()
const alert = (state: string, minute: number, target = '192.0.2.10', title = 'checkout failing') =>
  ({
    plane: 'network',
    kind: `alert.${state}`,
    severity: 'critical',
    title: state === 'resolved' ? `${title} (resolved)` : title,
    target,
    attributes: { rule_id: 'r1' },
    occurred_at: at(minute),
  }) as Signal
const incident = (signals: Signal[], extra: Partial<Incident> = {}): Incident => ({
  id: 'i1',
  tenant_id: 't',
  status: 'open',
  severity: 'critical',
  title: 'checkout failing',
  target: '192.0.2.10',
  started_at: signals[0].occurred_at,
  last_seen_at: signals[signals.length - 1].occurred_at,
  signal_count: signals.length,
  signals,
  ...extra,
})
const now = Date.parse(at(90))

describe('the story of an incident', () => {
  test('goes on while one of its alerts fires', () => {
    const story = storyOf(
      incident([alert('firing', 0), alert('firing', 5, '192.0.2.20'), alert('resolved', 20)]),
      [],
      now,
    )
    expect(story).toMatchObject({ state: 'going', seconds: 90 * 60 })
  })

  test('stopped when its last alert did, not when it was closed', () => {
    const story = storyOf(
      incident([alert('firing', 0), alert('resolved', 20)], {
        status: 'resolved',
        resolved_at: at(30),
      }),
      [],
      now,
    )
    expect(story).toMatchObject({ state: 'stopped', seconds: 20 * 60, also: [] })
  })

  test('fires again after it recovered', () => {
    const signals = [alert('firing', 0), alert('resolved', 20), alert('firing', 25)]
    expect(storyOf(incident(signals), [], now).state).toBe('going')
  })

  test('names what else was seen, each once, and the change before it', () => {
    const hijack = {
      ...alert('x', 3),
      plane: 'bgp',
      kind: 'bgp.possible_hijack',
      title: 'possible hijack of 192.0.2.0/24',
    }
    const change = (minute: number, title: string) =>
      ({
        event: { id: title, title, occurred_at: at(minute) },
        score: 1,
        reason: '',
      }) as unknown as ChangeCandidate
    const story = storyOf(
      incident([alert('firing', 0), hijack, { ...hijack, occurred_at: at(4) }]),
      [
        change(8, 'after it began'),
        change(-600, 'yesterday’s news'),
        change(-5, 'checkout v41 deployed'),
      ],
      now,
    )
    expect(story.also).toEqual(['possible hijack of 192.0.2.0/24'])
    expect(story.change).toEqual({ title: 'checkout v41 deployed', seconds: 300 })
  })

  test('a detection was only seen: nobody says when it ends', () => {
    const seen = { ...alert('x', 0), plane: 'threat', kind: 'ndr.beaconing' }
    expect(storyOf(incident([seen, { ...seen, occurred_at: at(60) }]), [], now)).toMatchObject({
      state: 'seen',
      seconds: 3600,
    })
  })

  // An evaluator read "open" on an incident about a stolen network, and could not learn whether it was still stolen
  // (DPR-1397).
  test('a stolen network is stolen until its end is noted', () => {
    const attributes = {
      finding: 'unexpected_origin|198.51.100.0/25|64666|router/1',
      new_origin_asn: '64666',
      new_as_path: '64501,64900,64666',
      'probectl.bgp.signed_origins': 'AS64510 up to /24',
      'probectl.bgp.visibility.monitor_id': 'm1',
    }
    const stolen = {
      ...alert('x', 0, '198.51.100.0/24', 'AS64666 announces 198.51.100.0/25'),
      plane: 'bgp',
      kind: 'bgp.possible_hijack',
      prefix: '198.51.100.0/25',
      attributes,
    }
    const over = { ...stolen, kind: 'bgp.over', title: 'gone', occurred_at: at(30) }
    const going = incident([stolen])
    expect(storyOf(going, [], now)).toMatchObject({ state: 'going', seconds: 90 * 60 })
    expect(storyOf(incident([stolen, over]), [], now)).toMatchObject({
      state: 'stopped',
      seconds: 30 * 60,
      also: ['AS64666 announces 198.51.100.0/25'],
    })
    expect(routeHref(going)).toBe('/planes/bgp?prefix=198.51.100.0%2F24')
    expect(announcementIn(going)).toEqual({
      prefix: '198.51.100.0/25',
      watched: '198.51.100.0/24',
      origin: 'AS64666',
      carriers: ['AS64501', 'AS64900'],
      signed: 'AS64510 up to /24',
    })
    expect(announcementIn(incident([alert('firing', 0)]))).toBeUndefined()
    expect(routeHref(incident([alert('firing', 0)]))).toBeUndefined()
  })

  // Pages, pings and calls of one office, and what they have in common. A change of the page that
  // failed first is no reason for the line, and that page is not what the incident is about.
  test('starts with the common cause, and names no change of one target', () => {
    const cause = {
      kind: 'place' as const,
      of: ['b'],
      summary: 'All 6 tests from or to probe-b are in trouble.',
    }
    const office = incident(
      [alert('firing', 0), alert('firing', 3, '10.22.0.10', 'Ping of the office: Packets lost')],
      { title: 'Connection trouble at probe-b', cause },
    )
    const release = {
      event: { title: 'Release 42', occurred_at: at(-5) },
    } as unknown as ChangeCandidate
    expect(storyOf(office, [release], now)).toEqual({
      what: cause.summary,
      state: 'going',
      seconds: 90 * 60,
      also: ['checkout failing', 'Ping of the office: Packets lost'],
    })
    expect(readableTarget(office)).toBe('')
  })

  test('writes a sentence, and leaves the name of a router alone', () => {
    const says = (summary: string) =>
      storyOf(incident([{ ...alert('firing', 0), summary }]), [], now).what
    expect(says('connection refused')).toBe('Connection refused.')
    expect(says('r-dc hears it from AS64501.')).toBe('r-dc hears it from AS64501.')
  })

  // Two offices watch one page. That one of them reaches it again does not end it for the other.
  test('goes on while one of two agents still sees it fail', () => {
    const seen = (state: string, minute: number, agent: string) => ({
      ...alert(state, minute),
      attributes: { rule_id: 'r1', agent_id: agent },
    })
    const signals = [seen('firing', 0, 'a'), seen('firing', 1, 'b'), seen('resolved', 20, 'a')]
    expect(storyOf(incident(signals), [], now)).toMatchObject({ state: 'going' })
  })
})

describe('the traffic behind an incident', () => {
  const href = (target: string, started = 60) =>
    trafficHref(incident([alert('firing', started, target)], { target }), now)

  test.each([
    ['198.51.100.5→203.0.113.9:443', 'src:198.51.100.5|dst:203.0.113.9|port:443'],
    ['203.0.113.9:443', 'dst:203.0.113.9|port:443'],
    ['203.0.113.9', 'dst:203.0.113.9'],
    ['198.51.100.5→203.0.113.9:0', 'src:198.51.100.5|dst:203.0.113.9'],
    ['[2001:db8::9]:443', 'dst:2001%3Adb8%3A%3A9|port:443'],
    ['2001:db8::9', 'dst:2001%3Adb8%3A%3A9'],
    ['203.0.113.0/24', 'dst:203.0.113.0%2F24'],
    ['2001:db8::/32', 'dst:2001%3Adb8%3A%3A%2F32'],
  ])('%s', (target, filters) => {
    const url = new URL(href(target) ?? '', 'http://x.invalid')
    expect(url.pathname).toBe('/planes/flow')
    expect(url.searchParams.get('flow_filters')).toBe(filters)
  })

  test('looks back far enough to hold the beginning', () => {
    expect(href('203.0.113.9', 60)).not.toContain('flow_range') // half an hour ago: the last hour
    expect(href('203.0.113.9', 0)).toContain('flow_range=6h')
  })

  test('opens the saved view of a traffic rule', () => {
    const attributes = { query_view_id: 'v 1', rule_id: 'r1' }
    const fired = { ...alert('firing', 0, 'query:r1:abc'), attributes }
    expect(trafficHref(incident([fired], { target: 'query:r1:abc' }), now)).toBe(
      '/planes/flow?traffic_of=v+1&flow_range=6h&rule=r1',
    )
  })

  test.each(['checkout.example.com', 'agent:hq', ''])(
    'offers nothing for %j, which names no address and no network',
    (target) => {
      expect(href(target)).toBeUndefined()
    },
  )
})

test('a target is shown only when a reader can use it', () => {
  expect(readableTarget({ target: 'query:58c6:e78c' })).toBe('')
  expect(readableTarget({ target: 'agent:hq' })).toBe('hq')
  expect(readableTarget({ target: '', prefix: '192.0.2.0/24' })).toBe('192.0.2.0/24')
})
