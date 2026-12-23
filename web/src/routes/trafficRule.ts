// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { AlertQuerySourceState } from '../api/alerts'
import type { FlowQueryFilterGroup } from '../api/flowExplorer'
import type { FlowQueryViewDefinition } from '../api/flowViews'
import type { FlowSender } from '../api/flowSenders'
import type { FlowFilter } from '../api/planes'
import type { FlowDDoSAssessmentInput } from '../api/sdk.gen'
import { prefixMeant } from './routeLookup'

/** Which traffic a rule adds up. */
export type TrafficOf =
  | { kind: 'site'; site: string }
  | { kind: 'router'; address: string }
  | { kind: 'network'; prefix: string; direction: 'to' | 'from' | 'both' }
  | { kind: 'service'; port: number }

/** The filter for that traffic, or nothing when it names nothing. */
export function filterFor(
  what: TrafficOf,
  senders: FlowSender[],
): FlowQueryFilterGroup | undefined {
  switch (what.kind) {
    case 'site': {
      const routers = senders.filter((each) => (each.site ?? '') === what.site)
      if (what.site === '' || routers.length === 0) return undefined
      return one(
        'exporter',
        'in',
        routers.map((each) => each.address),
      )
    }
    case 'router':
      return what.address === '' ? undefined : one('exporter', 'eq', [what.address])
    case 'network': {
      const prefix = networkMeant(what.prefix)
      if (!prefix) return undefined
      if (what.direction === 'to') return one('dst_addr', 'cidr', [prefix])
      if (what.direction === 'from') return one('src_addr', 'cidr', [prefix])
      return either('src_addr', 'dst_addr', 'cidr', [prefix])
    }
    case 'service':
      return Number.isInteger(what.port) && what.port > 0 && what.port < 65_536
        ? either('src_port', 'dst_port', 'eq', [String(what.port)])
        : undefined
  }
}

/**
 * The same traffic in the filters of the traffic page, or nothing when they cannot say it. It is
 * filterFor read backwards.
 */
export function pageFilters(
  filter: FlowQueryFilterGroup | undefined,
  senders: FlowSender[],
): FlowFilter[] | undefined {
  if (!filter) return []
  const [first, second, ...more] = filter.conditions ?? []
  if (!first || more.length > 0 || filter.mode === 'exclude') return undefined
  if (filter.groups?.length || filter.saved?.length) return undefined
  const values = first.values ?? []
  if (second) {
    const samePort =
      filter.match === 'any' &&
      first.field === 'src_port' &&
      second.field === 'dst_port' &&
      values.length === 1 &&
      second.values?.length === 1 &&
      second.values[0] === values[0]
    return samePort ? [{ field: 'port', value: values[0] }] : undefined
  }
  if (first.field === 'exporter' && values.length > 1) {
    const there = senders.filter((each) => values.includes(each.address))
    const site = there[0]?.site ?? ''
    const whole = senders.filter((each) => (each.site ?? '') === site)
    return site !== '' &&
      there.length === values.length &&
      whole.length === values.length &&
      there.every((each) => each.site === site)
      ? [{ field: 'site', value: site }]
      : undefined
  }
  const field = ({ exporter: 'exporter', dst_addr: 'dst', src_addr: 'src' } as const)[first.field]
  return field && values.length === 1 ? [{ field, value: values[0] }] : undefined
}

function one(field: string, op: string, values: string[]): FlowQueryFilterGroup {
  return { mode: 'include', match: 'all', conditions: [{ field, op, values }] }
}

function either(a: string, b: string, op: string, values: string[]): FlowQueryFilterGroup {
  return {
    mode: 'include',
    match: 'any',
    conditions: [
      { field: a, op, values },
      { field: b, op, values },
    ],
  }
}

/** A network as someone types it: a block as it is, an address as itself. */
export function networkMeant(text: string): string | undefined {
  const typed = text.trim()
  if (typed === '') return undefined
  if (typed.includes('/')) return prefixMeant(typed)
  return prefixMeant(`${typed}/${typed.includes(':') ? 128 : 32}`)
}

/** Megabits a second, as the bytes that a window of that many seconds holds. */
export function bytesFor(mbps: number, seconds: number): string {
  return String(Math.max(1, Math.round((mbps * 1_000_000 * seconds) / 8)))
}

/** The saved flow view that a rule reads. */
export function trafficView(
  name: string,
  seconds: number,
  filter: FlowQueryFilterGroup | undefined,
): FlowQueryViewDefinition {
  return {
    name,
    description: '',
    labels: [],
    visibility: 'tenant',
    time: { mode: 'lookback', lookback_seconds: seconds },
    auto_refresh_seconds: 0,
    plan: {
      view: 'table',
      group_by: [],
      ...(filter ? { filter } : {}),
      dataseries: 'auto',
      row_limit: 1,
      page_size: 1,
      metrics: [
        { measure: 'bytes', calculation: 'total', role: 'primary' },
        { measure: 'packets', calculation: 'total', role: 'additional' },
      ],
    },
  }
}

export const ATTACK_WINDOW = 60

/** What counts as an attack on a network: more than these rates for two minutes in a row. */
export interface AttackLimits {
  prefix: string
  mbps: number
  /** Packets a second. Without it, only the bits count. */
  pps?: number
}

const NEVER = '1000000000000000'

export function attackCondition(version: string, limits: AttackLimits): FlowDDoSAssessmentInput {
  return {
    version,
    prefix: limits.prefix,
    direction: 'ingress',
    period_seconds: ATTACK_WINDOW,
    reference_mode: 'fixed_limit',
    bytes_floor: bytesFor(limits.mbps, ATTACK_WINDOW),
    packets_floor: limits.pps ? String(Math.round(limits.pps * ATTACK_WINDOW)) : NEVER,
    growth_basis_points: 10_000,
    vector_share_basis_points: 6_000,
    min_observed_records: 1,
    min_observed_addresses: 2,
  }
}

/** The limits a rule was made with, to show and to change. */
export function attackLimits(input: FlowDDoSAssessmentInput): AttackLimits {
  const rate = (total: string, factor: number) => (Number(total) * factor) / input.period_seconds
  return {
    prefix: input.prefix,
    mbps: rate(input.bytes_floor, 8) / 1_000_000,
    ...(input.packets_floor === NEVER ? {} : { pps: rate(input.packets_floor, 1) }),
  }
}

/** The limit of a rule in bits a second, or nothing when it waits for something else. */
export function limitOf({ source, lookback_seconds: seconds }: AlertQuerySourceState) {
  const condition = source?.condition
  if (condition?.ddos) return attackLimits(condition.ddos).mbps * 1_000_000
  if (
    condition?.mode !== 'threshold' ||
    condition.metric !== 'bytes:total' ||
    !(condition.comparison === 'gt' || condition.comparison === 'gte') ||
    !seconds
  )
    return undefined
  const bits = (Number(condition.threshold) * 8) / seconds
  return bits > 0 ? bits : undefined
}

export const VENDORS = {
  'ios-xe': 'Cisco IOS XE',
  'ios-xr': 'Cisco IOS XR',
  junos: 'Juniper Junos',
  eos: 'Arista EOS',
  routeros: 'MikroTik RouterOS 7',
  fortios: 'Fortinet FortiGate',
  linux: 'Linux',
} as const

export type Vendor = keyof typeof VENDORS

/** The lines that make a router drop everything to one network, and those that undo it. */
export function dropCommands(vendor: Vendor, prefix: string): { drop: string[]; undo: string[] } {
  const v6 = prefix.includes(':')
  const [address, length] = prefix.split('/')
  const mask = v6 ? '' : maskOf(Number(length))
  switch (vendor) {
    case 'ios-xe': {
      const route = v6 ? `ipv6 route ${prefix} Null0` : `ip route ${address} ${mask} Null0`
      return {
        drop: ['configure terminal', route, 'end'],
        undo: ['configure terminal', `no ${route}`, 'end'],
      }
    }
    case 'ios-xr': {
      const route = `router static address-family ${v6 ? 'ipv6' : 'ipv4'} unicast ${prefix} Null0`
      return {
        drop: ['configure', route, 'commit', 'end'],
        undo: ['configure', `no ${route}`, 'commit', 'end'],
      }
    }
    case 'junos': {
      const route = `routing-options ${v6 ? 'rib inet6.0 ' : ''}static route ${prefix}`
      return {
        drop: ['configure', `set ${route} discard`, 'commit and-quit'],
        undo: ['configure', `delete ${route}`, 'commit and-quit'],
      }
    }
    case 'eos': {
      const route = `${v6 ? 'ipv6' : 'ip'} route ${prefix} Null0`
      return { drop: ['configure', route, 'end'], undo: ['configure', `no ${route}`, 'end'] }
    }
    case 'routeros': {
      const menu = v6 ? '/ipv6/route' : '/ip/route'
      return {
        drop: [`${menu}/add dst-address=${prefix} blackhole comment=probectl-drop`],
        undo: [`${menu}/remove [find where dst-address=${prefix} and comment=probectl-drop]`],
      }
    }
    case 'fortios':
      return {
        drop: [
          `config router ${v6 ? 'static6' : 'static'}`,
          'edit 0',
          v6 ? `set dst ${prefix}` : `set dst ${address} ${mask}`,
          'set blackhole enable',
          'next',
          'end',
        ],
        undo: [
          `show router ${v6 ? 'static6' : 'static'}`,
          `config router ${v6 ? 'static6' : 'static'}`,
          'delete <the number that the first command shows for this route>',
          'end',
        ],
      }
    case 'linux': {
      const ip = v6 ? 'ip -6 route' : 'ip route'
      return {
        drop: [`sudo ${ip} add blackhole ${prefix}`],
        undo: [`sudo ${ip} del blackhole ${prefix}`],
      }
    }
  }
}

function maskOf(bits: number): string {
  return [0, 1, 2, 3]
    .map((part) => 256 - 2 ** (8 - Math.min(8, Math.max(0, bits - part * 8))))
    .join('.')
}
