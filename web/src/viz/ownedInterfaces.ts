// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { PathEntityHop } from '../api/paths'
import type { PathHealthCounter } from '../api/sdk.gen'
import type { OverlayGraph } from './pathOverlay'

/** problem: errors rising or an interface at or above NEAR_CAPACITY_PCT.
 * healthy: the counters were judged and neither holds. unknown: no judgement. */
export type OwnedHealthState = 'problem' | 'healthy' | 'unknown'

/** A path responder that is one of the tenant's own interfaces, with what its
 * polled counters say over the page's window. */
export interface OwnedInterface {
  ip: string
  entityId: string
  /** The registry's name for it, when its record loaded. */
  name?: string
  deviceId?: string
  interfaceId?: string
  state: OwnedHealthState
  /** What the counters say, in words. */
  summary: string
  /** Each direction's utilisation, exactly as the API wrote it. */
  utilisation: { metric: string; percent: string }[]
}

/** Utilisation at or above this share of the interface is flagged. */
export const NEAR_CAPACITY_PCT = 90

const STATUS_WORDS: Record<string, string> = {
  counter_history_unavailable: 'Counter history is unavailable',
  no_original_observations: 'No counter polls in this window',
  not_current_polled_interface: 'Not a polled interface now',
  interface_unresolved_or_ambiguous: 'No single interface holds this address',
}

/** "probectl.device.if.in.errors" reads as "in errors". */
function metricWords(metric: string) {
  return metric.replace('probectl.device.if.', '').replace(/\./g, ' ')
}

/** The API writes utilisation as an exact ratio of integers; it is compared
 * here without rounding and shown as written. */
function utilisationOf(counter: PathHealthCounter) {
  const numerator = counter.utilization_numerator
  const denominator = counter.utilization_denominator
  if (!numerator || !denominator || !/^\d+$/.test(numerator) || !/^[1-9]\d*$/.test(denominator))
    return undefined
  return {
    metric: metricWords(counter.metric),
    percent: denominator === '1' ? `${numerator}%` : `${numerator}/${denominator}%`,
    high: BigInt(numerator) >= BigInt(NEAR_CAPACITY_PCT) * BigInt(denominator),
  }
}

function judge(hop: PathEntityHop, entityId: string, name?: string): OwnedInterface {
  const health = hop.health
  const base = {
    ip: hop.ip,
    entityId,
    ...(name ? { name } : {}),
    deviceId: health?.device_id,
    interfaceId: health?.interface_id,
  }
  if (!health)
    return {
      ...base,
      state: 'unknown',
      summary: 'Interface health needs the metrics.read permission',
      utilisation: [],
    }
  if (health.status !== 'observed_originals')
    return {
      ...base,
      state: 'unknown',
      summary: STATUS_WORDS[health.status] ?? health.status.replace(/_/g, ' '),
      utilisation: [],
    }
  const trends = health.error_trends ?? []
  const rising = trends
    .filter((trend) => trend.state === 'rising_minimum_rate')
    .map((trend) => metricWords(trend.metric))
  const judgedErrors = trends.some(
    (trend) => trend.state === 'within_baseline' || trend.state === 'below_baseline',
  )
  const measured = health.counters.flatMap((counter) => {
    const utilisation = utilisationOf(counter)
    return utilisation ? [utilisation] : []
  })
  const busy = measured.filter((utilisation) => utilisation.high)
  const utilisation = measured.map(({ metric, percent }) => ({ metric, percent }))
  const problems = [
    ...(rising.length > 0 ? [`errors rising (${rising.join(', ')})`] : []),
    ...(busy.length > 0
      ? [`${busy.map((u) => `${u.metric} ${u.percent}`).join(', ')} utilised`]
      : []),
  ]
  if (problems.length > 0) {
    const words = problems.join('; ')
    return {
      ...base,
      state: 'problem',
      summary: words.charAt(0).toUpperCase() + words.slice(1),
      utilisation,
    }
  }
  if (judgedErrors || measured.length > 0)
    return {
      ...base,
      state: 'healthy',
      summary: `No rising errors; utilisation under ${NEAR_CAPACITY_PCT}%`,
      utilisation,
    }
  return {
    ...base,
    state: 'unknown',
    summary: 'Counters polled, too little history to judge',
    utilisation,
  }
}

/** The path's responders that resolved to one of the tenant's own entities,
 * by address. Unresolved or conflicting identities are left out: the graph
 * claims a device only when the tenant's registry does. */
export function ownedInterfaces(
  items: readonly PathEntityHop[],
  names?: ReadonlyMap<string, string>,
): Map<string, OwnedInterface> {
  const owned = new Map<string, OwnedInterface>()
  for (const hop of items) {
    const entityId = hop.resolution.entity_id
    if (hop.resolution.status !== 'resolved' || !entityId || owned.has(hop.ip)) continue
    owned.set(hop.ip, judge(hop, entityId, names?.get(entityId)))
  }
  return owned
}

/** The entities a path's responders resolved to, for a name lookup. */
export function ownedEntityIDs(items: readonly PathEntityHop[], limit = 32): string[] {
  const ids = new Set<string>()
  for (const hop of items) {
    const id = hop.resolution.entity_id
    if (hop.resolution.status === 'resolved' && id) ids.add(id)
  }
  return Array.from(ids).slice(0, limit)
}

/** How the path view names one of the tenant's devices. */
/** The tenant's own interfaces among the hops on the graph, collapsed ones
 * included, problems first. */
export function ownedOnGraph(
  graph: OverlayGraph,
  owned?: ReadonlyMap<string, OwnedInterface>,
): OwnedInterface[] {
  if (!owned || owned.size === 0) return []
  const ips = new Set(
    graph.nodes.flatMap((n) => [n.ip, ...(n.members ?? []).map((m) => m.ip)]).filter(Boolean),
  )
  return Array.from(owned.values())
    .filter((o) => ips.has(o.ip))
    .sort((a, b) => Number(b.state === 'problem') - Number(a.state === 'problem'))
}

export function deviceName(owned: OwnedInterface): string {
  return owned.name ?? owned.entityId
}
