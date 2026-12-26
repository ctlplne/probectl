// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { ChangeCandidate, Incident, Signal } from '../api/incidents'
import type { FlowFilter } from '../api/planes'
import {
  FLOW_RANGES,
  FLOW_RANGE_KEYS,
  flowViewParams,
  trafficOfView,
  type FlowRange,
} from './flowView'

/** What an incident is about, for a reader. Some rules only have an internal key, and an incident
 * with a common cause keeps the target of its first signal, which is only one of the things it is about. */
export function readableTarget(
  incident: Pick<Incident, 'target' | 'prefix'> & { cause?: unknown },
): string {
  const target = incident.target ?? ''
  if (incident.cause || /^(query|path-error):/.test(target)) return ''
  return target.replace(/^agent:/, '') || incident.prefix || ''
}

export interface IncidentStory {
  /** What the first signal measured or saw, unless the incident's name says it already. */
  what?: string
  /** 'going' while an alert in it fires, 'stopped' once every one is over; without alerts 'seen'. */
  state: 'going' | 'stopped' | 'seen'
  seconds: number
  /** What else was seen, each thing once, without the one that the incident is named after. */
  also: string[]
  /** The most likely change shortly before it began, and how long before. */
  change?: { title: string; seconds: number }
}

const seconds = (from: string, to: string | number) =>
  Math.max(0, (new Date(to).getTime() - new Date(from).getTime()) / 1000)

/** A change is named as a likely cause when it came at most two hours before. */
const LIKELY = 7_200

/** An alert of a rule, or a finding of a routing watch: its end is reported, too. */
const isAlert = (signal: Signal) =>
  signal.kind.startsWith('alert.') || Boolean(signal.attributes?.finding)
/** An alert that ended carries the severity of the alert, and is good news. */
export const isEnd = (signal: Pick<Signal, 'kind'>) =>
  signal.kind === 'alert.resolved' || signal.kind === 'bgp.over' || signal.kind === 'slo.over'
const subject = (signal: Signal) =>
  signal.attributes?.finding ??
  [signal.attributes?.rule_id, signal.target, signal.attributes?.agent_id].join('|')

export function storyOf(
  incident: Incident,
  changes: ChangeCandidate[],
  now = Date.now(),
): IncidentStory {
  const signals = [...(incident.signals ?? [])].sort((a, b) =>
    a.occurred_at.localeCompare(b.occurred_at),
  )
  const alerts = signals.filter(isAlert)
  const fires = alerts.some(
    (alert) =>
      !isEnd(alert) &&
      !alerts.some(
        (end) =>
          isEnd(end) && subject(end) === subject(alert) && end.occurred_at >= alert.occurred_at,
      ),
  )
  const state = alerts.length === 0 ? 'seen' : fires ? 'going' : 'stopped'
  const what =
    incident.cause?.summary ?? signals.find((each) => !isEnd(each) && each.summary)?.summary ?? ''
  const open = incident.status === 'open'
  // The changes are those of one target. They say nothing about the line of an office.
  const before = (incident.cause ? [] : changes)
    .map((each) => ({
      title: each.event.title,
      seconds: seconds(each.event.occurred_at, incident.started_at),
      earlier: each.event.occurred_at <= incident.started_at,
    }))
    .find((each) => each.earlier && each.title && each.seconds <= LIKELY)
  return {
    ...(what && !incident.title.includes(what) ? { what: asSentence(what) } : {}),
    state: open || state !== 'going' ? state : 'stopped',
    seconds: seconds(incident.started_at, open && state === 'going' ? now : incident.last_seen_at),
    also: [
      ...new Set(signals.filter((each) => !isEnd(each) && each.title).map((each) => each.title)),
    ].filter((title) => title !== incident.title),
    ...(before ? { change: { title: before.title, seconds: before.seconds } } : {}),
  }
}

/** A name such as r-dc keeps its small letters, also in the first place. */
function asSentence(text: string): string {
  const upper = /^\p{Ll}+[\s,]/u.test(text) ? text.charAt(0).toUpperCase() + text.slice(1) : text
  return /[.!?…]$/.test(upper) ? upper : `${upper}.`
}

/** Somebody else's announcement that an incident is about, with who passed it on, the nearest first. */
export interface Announcement {
  prefix: string
  watched: string
  origin: string
  carriers: string[]
  signed?: string
}

export function announcementIn(incident: Incident): Announcement | undefined {
  const signal = incident.signals?.find((each) => each.kind === 'bgp.possible_hijack')
  const origin = signal?.attributes?.new_origin_asn
  if (!signal?.prefix || !origin) return undefined
  const path = (signal.attributes?.new_as_path ?? '').split(',').filter((asn) => asn !== '')
  return {
    prefix: signal.prefix,
    watched: signal.target || signal.prefix,
    origin: `AS${origin}`,
    carriers: [...new Set(path.filter((asn) => asn !== origin))].map((asn) => `AS${asn}`),
    signed: signal.attributes?.['probectl.bgp.signed_origins'],
  }
}

/** Where to see how a watched network is announced now, for an incident about one. */
export function routeHref(incident: Incident): string | undefined {
  const signal = incident.signals?.find(
    (each) => each.attributes?.['probectl.bgp.visibility.monitor_id'],
  )
  return signal?.target ? `/planes/bgp?prefix=${encodeURIComponent(signal.target)}` : undefined
}

/** The shortest range of the traffic page that still holds what began at a time. */
export function rangeSince(began: string, now = Date.now()): FlowRange {
  const back = seconds(began, now) + 300
  return FLOW_RANGE_KEYS.find((key) => FLOW_RANGES[key].seconds >= back) ?? '168h'
}

/** Where to see the traffic that an incident is about, or nothing when no traffic can be named. */
export function trafficHref(incident: Incident, now = Date.now()): string | undefined {
  const rule = incident.signals?.find((each) => each.attributes?.query_view_id)?.attributes
  const range = rangeSince(incident.started_at, now)
  if (rule) return trafficOfView(rule.query_view_id, range, rule.rule_id)
  const filters = trafficFilters(
    readableTarget(incident) || (incident.title.match(NETWORK)?.[0] ?? ''),
  )
  if (filters.length === 0) return undefined
  const params = new URLSearchParams(flowViewParams({ by: 'pair', range, filters }))
  return `/planes/flow?${params}`
}

/** A network such as 192.0.2.0/24 or 2001:db8::/32. A traffic rule's incident is named after it. */
const NETWORK = /(?:\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}|[0-9a-f]{1,4}:[0-9a-f:]+\/\d{1,3})/i

/** "10.0.0.5→203.0.113.9:443", "203.0.113.9:443", "[2001:db8::1]:443", one address or a network. */
function trafficFilters(target: string): FlowFilter[] {
  if (target.match(NETWORK)?.[0] === target) return [{ field: 'dst', value: target }]
  const [from, to] = target.includes('→') ? target.split('→') : [undefined, target]
  const service = /^\[?([0-9a-f:.]+?)\]?(?::(\d+))?$/i
  const whole = to && isAddress(to) ? { address: to, port: undefined } : undefined
  const parts = whole ?? { address: to?.match(service)?.[1], port: to?.match(service)?.[2] }
  if (!parts.address || !isAddress(parts.address)) return []
  return [
    ...(from && isAddress(from) ? [{ field: 'src', value: from } as const] : []),
    { field: 'dst', value: parts.address } as const,
    ...(parts.port && parts.port !== '0' ? [{ field: 'port', value: parts.port } as const] : []),
  ]
}

function isAddress(text: string): boolean {
  return (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(text) ||
    (/^[0-9a-f:]+$/i.test(text) && text.split(':').length > 2)
  )
}
