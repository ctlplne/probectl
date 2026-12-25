// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

/** One metric a rule can watch, described in operator terms. */
export interface WatchMetric {
  metric: string
  label: string
  /** What one value means, so a threshold reads in the right unit. */
  unit: string
}

/**
 * The metrics the control plane writes, by what an operator wants to watch.
 * The rule form offers these instead of asking for a raw metric name; a
 * custom metric stays possible under "Custom metric".
 */
export const WATCH_METRICS: WatchMetric[] = [
  { metric: 'probectl_probe_success', label: 'Test result (1 passed, 0 failed)', unit: '1 or 0' },
  { metric: 'probectl_probe_duration_seconds', label: 'Test duration', unit: 'seconds' },
  { metric: 'probectl_probe_loss_ratio', label: 'Test packet loss', unit: 'ratio 0 to 1' },
  { metric: 'probectl_probe_rtt_avg_ms', label: 'Test average round trip', unit: 'milliseconds' },
  {
    metric: 'probectl_probe_recent_loss_ratio',
    label: 'Test packet loss over ten minutes',
    unit: 'ratio 0 to 1',
  },
  {
    metric: 'probectl_probe_recent_mos',
    label: 'How the last three calls sounded',
    unit: '1 to 5',
  },
  {
    metric: 'probectl_probe_added_delay_ms',
    label: 'Test round trip above its usual',
    unit: 'milliseconds',
  },
  { metric: 'probectl_agent_up', label: 'Agent online (1) or offline (0)', unit: '1 or 0' },
  { metric: 'probectl_device_reachable', label: 'Device answered its last poll', unit: '1 or 0' },
  {
    metric: 'probectl_device_if_oper_status',
    label: 'Interface up (1) or down (0)',
    unit: '1 or 0',
  },
  {
    metric: 'probectl_device_if_errors_increase',
    label: 'Interface errors since the last poll',
    unit: 'packets',
  },
  { metric: 'probectl_device_if_utilization', label: 'Interface use', unit: 'percent' },
  {
    metric: 'probectl_device_if_in_bits_per_second',
    label: 'Interface traffic in',
    unit: 'bits per second',
  },
  {
    metric: 'probectl_device_if_out_bits_per_second',
    label: 'Interface traffic out',
    unit: 'bits per second',
  },
  { metric: 'probectl_device_cpu_utilization', label: 'Device CPU', unit: 'percent' },
  {
    metric: 'probectl_device_sensor_temperature_celsius',
    label: 'Device temperature',
    unit: '°C',
  },
]

export function watchMetricLabel(metric: string): string | undefined {
  return WATCH_METRICS.find((m) => m.metric === metric)?.label
}

/** What the operator picked in the "what do you want to watch" step. */
export type WatchKind =
  | 'test-fails'
  | 'test-slow'
  | 'test-unusual'
  | 'test-loss'
  | 'agent-offline'
  | 'device-unreachable'
  | 'interface-down'
  | 'interface-errors'
  | 'interface-full'
  | 'traffic-rate'
  | 'flow-query'
  | 'path-errors'
  | 'seasonal-flow'
  | 'custom'

export interface WatchOption {
  kind: WatchKind
  title: string
  description: string
  /** Which subject picker the next step shows, if any. */
  subject?: 'test' | 'agent' | 'device'
}

export const WATCH_OPTIONS: WatchOption[] = [
  {
    kind: 'test-fails',
    title: 'A test fails',
    description: 'Alert when a synthetic test stops succeeding.',
    subject: 'test',
  },
  {
    kind: 'test-slow',
    title: 'A test gets slow',
    description: 'Alert when a test takes longer than a time you set.',
    subject: 'test',
  },
  {
    kind: 'test-unusual',
    title: 'A test is slower than usual',
    description:
      'Alert when a test takes clearly longer than its own recent normal. No threshold to pick.',
    subject: 'test',
  },
  {
    kind: 'test-loss',
    title: 'A test loses packets',
    description: 'Alert when ICMP or UDP loss goes above a share you set.',
    subject: 'test',
  },
  {
    kind: 'agent-offline',
    title: 'An agent goes offline',
    description: 'Alert when an agent that has connected stops reporting.',
    subject: 'agent',
  },
  {
    kind: 'device-unreachable',
    title: 'A device stops answering',
    description: 'Alert when a polled device fails its SNMP poll.',
    subject: 'device',
  },
  {
    kind: 'interface-down',
    title: 'An interface goes down',
    description: 'Alert when a polled interface reports it is not up.',
    subject: 'device',
  },
  {
    kind: 'interface-errors',
    title: 'An interface takes errors',
    description: 'Alert when an interface counts new input or output errors.',
    subject: 'device',
  },
  {
    kind: 'interface-full',
    title: 'An interface fills up',
    description: 'Alert when an interface uses more of its speed than a share you set.',
    subject: 'device',
  },
  {
    kind: 'traffic-rate',
    title: 'Traffic goes over a rate',
    description: 'Alert when a site, a router, a network or a service carries more than you allow.',
  },
  {
    kind: 'flow-query',
    title: 'A saved flow query matches',
    description: 'Alert on the result of a saved Explorer query.',
  },
  {
    kind: 'path-errors',
    title: 'Errors climb on a test’s path',
    description: 'Alert when an interface on one of your tests’ paths takes rising errors.',
  },
  {
    kind: 'seasonal-flow',
    title: 'Flow leaves its normal pattern',
    description: 'Alert when traffic deviates from its seasonal baseline.',
  },
  {
    kind: 'custom',
    title: 'A custom metric',
    description: 'Pick any metric the control plane stores and set the condition yourself.',
  },
]

/** The rule a watch choice starts from; the form still lets the operator edit it. */
export interface RulePreset {
  name: string
  metric: string
  match?: Record<string, string>
  comparison: 'gt' | 'gte' | 'lt' | 'lte'
  threshold: number
  severity: 'info' | 'warning' | 'critical'
  forN: number
  /** Human sentence shown in place of the raw metric. */
  watching: string
  /** Unit of the threshold, when the operator sets one. */
  thresholdUnit?: string
  /** A baseline preset learns the normal instead of taking a threshold. */
  type?: 'threshold' | 'baseline'
  window?: number
  sensitivity?: number
}

export interface WatchSubject {
  /** Label key and value that narrow the rule to one subject; absent = every subject. */
  key?: string
  value?: string
  /** Name to show; the subject's display name. */
  name?: string
  /** What a test measures of each packet. How long its run takes says nothing about that. */
  roundTrip?: 'rtt' | 'connect'
}

const RUN_TIME = 'probectl_probe_duration_seconds'
const ROUND_TRIP = {
  rtt: 'probectl_probe_rtt_avg_ms',
  connect: 'probectl_probe_connect_avg_ms',
}

function scoped(subject: WatchSubject): Record<string, string> | undefined {
  return subject.key && subject.value ? { [subject.key]: subject.value } : undefined
}

export function presetFor(kind: WatchKind, subject: WatchSubject): RulePreset | null {
  const who = subject.name ?? ''
  const match = scoped(subject)
  switch (kind) {
    case 'test-fails':
      return {
        name: who ? `${who} failing` : 'Any test failing',
        metric: 'probectl_probe_success',
        match,
        comparison: 'lt',
        threshold: 1,
        severity: 'critical',
        forN: 2,
        watching: who ? `Test ${who} fails` : 'Any test fails',
      }
    case 'test-slow':
      return {
        name: who ? `${who} slow` : 'Any test slow',
        ...(subject.roundTrip
          ? {
              metric: ROUND_TRIP[subject.roundTrip],
              threshold: 100,
              thresholdUnit: 'milliseconds',
            }
          : { metric: RUN_TIME, threshold: 1, thresholdUnit: 'seconds' }),
        match,
        comparison: 'gt',
        severity: 'warning',
        forN: 3,
        watching: who
          ? `Test ${who} takes longer than the threshold`
          : 'Any test takes longer than the threshold',
      }
    case 'test-unusual':
      return {
        name: who ? `${who} slower than usual` : 'Any test slower than usual',
        metric: subject.roundTrip ? ROUND_TRIP[subject.roundTrip] : RUN_TIME,
        match,
        type: 'baseline',
        comparison: 'gt',
        threshold: 0,
        window: 20,
        sensitivity: 3,
        severity: 'warning',
        forN: 3,
        watching: who
          ? `Test ${who} takes clearly longer than its recent normal`
          : 'Any test takes clearly longer than its recent normal',
      }
    case 'test-loss':
      return {
        name: who ? `${who} packet loss` : 'Any test packet loss',
        metric: 'probectl_probe_loss_ratio',
        match,
        comparison: 'gt',
        threshold: 0.05,
        severity: 'warning',
        forN: 3,
        watching: who
          ? `Test ${who} loses more packets than the threshold`
          : 'Any test loses more packets than the threshold',
        thresholdUnit: 'share of packets, 0 to 1',
      }
    case 'agent-offline':
      return {
        name: who ? `${who} offline` : 'Any agent offline',
        metric: 'probectl_agent_up',
        match,
        comparison: 'lt',
        threshold: 1,
        severity: 'warning',
        forN: 2,
        watching: who ? `Agent ${who} stops reporting` : 'Any agent stops reporting',
      }
    case 'device-unreachable':
      return {
        name: who ? `${who} unreachable` : 'Any device unreachable',
        metric: 'probectl_device_reachable',
        match,
        comparison: 'lt',
        threshold: 1,
        severity: 'critical',
        forN: 2,
        watching: who ? `Device ${who} stops answering` : 'Any device stops answering',
      }
    case 'interface-down':
      return {
        name: who ? `${who} interface down` : 'Any interface down',
        metric: 'probectl_device_if_oper_status',
        match,
        comparison: 'lt',
        threshold: 1,
        severity: 'warning',
        forN: 2,
        watching: who ? `An interface on ${who} goes down` : 'Any interface goes down',
      }
    case 'interface-errors':
      return {
        name: who ? `${who} interface errors` : 'Any interface errors',
        metric: 'probectl_device_if_errors_increase',
        match,
        comparison: 'gt',
        threshold: 0,
        severity: 'warning',
        forN: 2,
        watching: who
          ? `An interface on ${who} counts new errors`
          : 'Any interface counts new errors',
        thresholdUnit: 'errors per poll',
      }
    case 'interface-full':
      return {
        name: who ? `${who} interface filling up` : 'Any interface filling up',
        metric: 'probectl_device_if_utilization',
        match,
        comparison: 'gt',
        threshold: 80,
        severity: 'warning',
        forN: 3,
        watching: who
          ? `An interface on ${who} uses more of its speed than the threshold`
          : 'Any interface uses more of its speed than the threshold',
        thresholdUnit: 'percent of its speed',
      }
    default:
      return null
  }
}
