// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import {
  pathHealthAlertMetric,
  savedQueryAlertMetric,
  seasonalFlowAlertMetric,
  type ActiveAlert,
  type AlertEvaluationState,
  type AlertRule,
} from '../api/alerts'
import type { AlertQuerySourceState } from '../api/sdk.gen'
import {
  formatCount,
  formatDecimal,
  formatPercentValue,
  formatRatioPercent,
  formatScaledBitRate,
} from '../i18n/number'
import { WATCH_METRICS, watchMetricLabel } from './alertWatch'
import { attackLimits } from './trafficRule'

const trapAlertMetric = 'probectl_device_trap'

export const COMPARED: Record<string, string> = {
  gt: 'above',
  gte: 'at least',
  lt: 'below',
  lte: 'at most',
}

export function labelText(labels?: Record<string, string>): string {
  if (!labels) return ''
  return Object.entries(labels)
    .filter(([k]) => k !== 'tenant_id') // the tenant is ambient (always-visible indicator)
    .map(([k, v]) => `${k}=${v}`)
    .join(', ')
}

const PROVIDERS: Record<string, string> = {
  halopsa: 'HaloPSA',
  pagerduty: 'PagerDuty',
  servicenow: 'ServiceNow',
  teams: 'Microsoft Teams',
}

export function providerLabel(provider: string): string {
  if (PROVIDERS[provider]) return PROVIDERS[provider]
  return provider
    .split(/[-_]/)
    .map((s) => (s ? s[0].toUpperCase() + s.slice(1) : s))
    .join(' ')
}

/** What a rule or an alert is about, in words where there are some. */
export function watchedThing(metric: string): string {
  if (metric === savedQueryAlertMetric) return 'Flow traffic'
  if (metric === pathHealthAlertMetric) return 'Errors on a test’s path'
  if (metric === seasonalFlowAlertMetric) return 'Flow traffic, against its usual pattern'
  if (metric === trapAlertMetric) return 'An SNMP trap'
  return watchMetricLabel(metric) ?? metric
}

/** What it means when a metric that is only ever 1 or 0 falls to 0. */
const FALLS: Record<string, string> = {
  probectl_probe_success: 'A test run fails',
  probectl_agent_up: 'An agent is offline',
  probectl_device_reachable: 'A device does not answer its poll',
  probectl_device_if_oper_status: 'An interface is down',
}

export function fallsToZero(r: AlertRule): string | undefined {
  return r.type === 'threshold' && r.comparison === 'lt' && r.threshold === 1
    ? FALLS[r.metric]
    : undefined
}

/** A limit in the unit of its metric: "2 s", "80%", "50 Mbps". */
export function limitText(metric: string, value: number): string {
  const number = formatDecimal(value, undefined, { maximumFractionDigits: 3 })
  switch (WATCH_METRICS.find((each) => each.metric === metric)?.unit) {
    case 'seconds':
      return `${number} s`
    case 'milliseconds':
      return `${number} ms`
    case 'percent':
      return formatPercentValue(value, undefined, { maximumFractionDigits: 1 })
    case 'ratio 0 to 1':
      return formatRatioPercent(value, undefined, { maximumFractionDigits: 1 })
    case 'bits per second':
      return formatScaledBitRate(value)
    case '°C':
      return `${number} °C`
    default:
      return number
  }
}

/** What a rule about flow traffic waits for: "above 50 Mbps, averaged over 5 minutes". */
export function sourceCondition(state: AlertQuerySourceState): string {
  const { source, lookback_seconds: seconds } = state
  if (!source) return 'choose a saved flow view to resume'
  if (state.stale_revision)
    return 'on hold: its saved flow view was changed. Choose "Change the flow query" to go on.'
  const { mode, metric = '', comparison, threshold, ddos } = source.condition
  if (ddos) {
    const limits = attackLimits(ddos)
    const packets = limits.pps ? ` or ${formatDecimal(limits.pps)} packets a second` : ''
    return `an attack on ${limits.prefix}: above ${formatScaledBitRate(limits.mbps * 1_000_000)}${packets}`
  }
  if (mode === 'new_group') return 'something new appears in its saved flow view'
  if (mode !== 'threshold') return 'changing against the time before'
  return `${COMPARED[comparison ?? 'gt']} ${flowLimit(metric, Number(threshold), seconds)}`
}

function windowText(seconds: number): string {
  if (seconds % 3600 === 0) return formatCount(seconds / 3600, 'hour', 'hours')
  if (seconds % 60 === 0) return formatCount(seconds / 60, 'minute', 'minutes')
  return formatCount(seconds, 'second', 'seconds')
}

/** An amount of a flow rule. A total over a window reads as the average that it means. */
export function flowAmount(metric: string, amount: number, seconds?: number): string {
  const [measure, calculation] = metric.split(':')
  const averaged = calculation === 'total' && seconds
  const value = averaged ? amount / seconds : amount
  if (measure === 'bps' || (measure === 'bytes' && averaged))
    return formatScaledBitRate(measure === 'bps' ? value : value * 8)
  if (measure === 'pps' || (measure === 'packets' && averaged))
    return `${formatDecimal(value, undefined, { maximumFractionDigits: 1 })} packets a second`
  return `${formatDecimal(amount, undefined, { maximumFractionDigits: 3 })} ${measure}`
}

/** The same with the window that it is the average of. */
export function flowLimit(metric: string, limit: number, seconds?: number): string {
  const [measure, calculation] = metric.split(':')
  const averaged =
    calculation === 'total' && seconds && ['bytes', 'packets', 'bps', 'pps'].includes(measure)
  return `${flowAmount(metric, limit, seconds)}${averaged ? `, averaged over ${windowText(seconds)}` : ''}`
}

/** The test, device or agent an alert is about. */
export function alertSubject(a: ActiveAlert): string {
  if (a.subject) return a.subject
  const labels = a.labels ?? {}
  const device = labels.device_name ?? labels.device
  if (device) return [device, labels.if_name].filter(Boolean).join(' ')
  return (
    labels.server_address ??
    labels.agent_name ??
    (a.metric === savedQueryAlertMetric ? a.rule_name : labelText(a.labels) || a.rule_name)
  )
}

/** What was measured, as a sentence. It starts with a name, which stays as it was given, or with
 *  the reason. */
export function alertSentence(a: ActiveAlert): string {
  const text =
    a.sentence ||
    (a.reason ? a.reason.charAt(0).toUpperCase() + a.reason.slice(1) : watchedThing(a.metric))
  return /[.!?…]$/.test(text) ? text : `${text}.`
}

/** The question that a person who sees this alert would ask, as an address of the Ask page. */
export function askAboutAlert(a: ActiveAlert): string {
  const about = alertSubject(a)
  const target = a.labels?.server_address ?? a.labels?.device
  return `/ask?${new URLSearchParams({
    question:
      about === a.rule_name
        ? `Why does "${a.rule_name}" fire?`
        : `Why does "${a.rule_name}" fire on ${about}?`,
    ...(target ? { target } : {}),
    ...(a.incident_id ? { incident_id: a.incident_id } : {}),
  })}`
}

/** stateTone maps an active alert's display state to a Badge tone. */
export function stateTone(s: 'firing' | 'silenced' | 'acked'): 'danger' | 'neutral' | 'info' {
  if (s === 'firing') return 'danger'
  if (s === 'acked') return 'info'
  return 'neutral'
}

/** What a state is called on the page. The API and the CLI say silenced and acked. */
export const STATE_WORDS = {
  firing: 'firing',
  silenced: 'muted',
  acked: 'acknowledged',
} as const

export function evaluationTone(
  state: AlertEvaluationState,
): 'danger' | 'neutral' | 'info' | 'success' | 'warning' {
  if (state === 'firing' || state === 'steady') return 'danger'
  if (state === 'pending' || state === 'warming') return 'warning'
  if (state === 'normal' || state === 'resolved') return 'success'
  if (state === 'no_data') return 'neutral'
  return 'info'
}

/** What one step of the history means. */
export const EVALUATION_WORDS: Record<AlertEvaluationState, string> = {
  no_data: 'nothing measured',
  warming: 'learning what is usual',
  normal: 'fine',
  pending: 'bad, waiting for one more',
  firing: 'fired',
  steady: 'still firing',
  resolved: 'over',
}
