// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { DeviceMetricSummary } from '../api/planes'

// GET /v1/device/metrics answers with the newest sample of every series. These
// rows lay them out the way an operator reads a device: one row for the device,
// one for each interface and one for each component.

const metricPrefix = 'probectl_device_'

export interface DeviceRow {
  key: string
  device: string
  deviceName?: string
  source?: string
  /** The newest reading of any of this row's series. */
  lastSeen: string
  values: Record<string, number>
  readAt: Record<string, number>
  /** When the device last sent something by itself (gNMI), in milliseconds. */
  streamedAt?: number
}

export interface InterfaceRow extends DeviceRow {
  ifIndex: number
  ifName: string
}

export interface ComponentRow extends DeviceRow {
  component: string
  physicalChannel?: string
}

/** A streamed device sends its series a little apart; a polled one all at once. */
const SAME_READING_MS = 90_000
/** A device whose newest reading is older than this has gone quiet. */
const QUIET_MS = 15 * 60_000

/**
 * current returns a value only if the row's newest reading still had it. The
 * newest sample of a series can be old: an interface that went down has no
 * traffic rate any more, and must not show the one from before.
 */
export function current(row: DeviceRow, name: string): number | undefined {
  const at = row.readAt[name]
  if (at === undefined || Date.parse(row.lastSeen) - at > SAME_READING_MS) return undefined
  return row.values[name]
}

export type DeviceState = 'up' | 'down' | 'quiet'

export function deviceState(row: DeviceRow, now: number): DeviceState {
  if (now - Date.parse(row.lastSeen) > QUIET_MS) return 'quiet'
  return current(row, 'reachable') === 0 ? 'down' : 'up'
}

/** The faster direction of an interface, in bits per second. */
export function interfaceRate(row: InterfaceRow): number {
  return Math.max(
    current(row, 'if_in_bits_per_second') ?? 0,
    current(row, 'if_out_bits_per_second') ?? 0,
  )
}

export type InterfaceOrder = 'use' | 'errors' | 'name'

export function sortInterfaces(rows: InterfaceRow[], order: InterfaceOrder): InterfaceRow[] {
  const byName = (a: InterfaceRow, b: InterfaceRow) =>
    byDevice(a, b) || a.ifIndex - b.ifIndex || a.ifName.localeCompare(b.ifName)
  const total = (r: InterfaceRow) => (r.values.if_in_errors ?? 0) + (r.values.if_out_errors ?? 0)
  const compare: Record<InterfaceOrder, (a: InterfaceRow, b: InterfaceRow) => number> = {
    use: (a, b) =>
      (current(b, 'if_utilization') ?? 0) - (current(a, 'if_utilization') ?? 0) ||
      interfaceRate(b) - interfaceRate(a),
    errors: (a, b) =>
      (current(b, 'if_errors_increase') ?? 0) - (current(a, 'if_errors_increase') ?? 0) ||
      total(b) - total(a),
    name: () => 0,
  }
  return [...rows].sort((a, b) => compare[order](a, b) || byName(a, b))
}

function byDevice(a: DeviceRow, b: DeviceRow): number {
  return (
    (a.deviceName || a.device).localeCompare(b.deviceName || b.device) ||
    a.device.localeCompare(b.device)
  )
}

/** deviceReadings groups the per-series samples into rows. */
export function deviceReadings(items: DeviceMetricSummary[]): {
  devices: DeviceRow[]
  interfaces: InterfaceRow[]
  components: ComponentRow[]
} {
  const devices = new Map<string, DeviceRow>()
  const interfaces = new Map<string, InterfaceRow>()
  // Streaming names an interface and gives no number; polling gives both. The one
  // number that a name has on a device joins them.
  const numbers = new Map<string, Set<string>>()
  for (const m of items) {
    if (!m.if_name || !m.if_index) continue
    const key = `${m.agent_id ?? ''}|${m.device}|${m.if_name}`
    numbers.set(key, (numbers.get(key) ?? new Set()).add(m.if_index))
  }
  const components = new Map<string, ComponentRow>()
  const streamed = new Map<string, number>()
  const add = (row: DeviceRow, m: DeviceMetricSummary) => {
    const name = m.metric.startsWith(metricPrefix) ? m.metric.slice(metricPrefix.length) : m.metric
    const at = Date.parse(m.last_seen)
    // A device that is polled and streamed gives some readings twice.
    if (at >= (row.readAt[name] ?? 0)) {
      row.values[name] = m.value
      row.readAt[name] = at
    }
    if (at > Date.parse(row.lastSeen)) row.lastSeen = m.last_seen
    row.deviceName ??= m.device_name || undefined
  }
  for (const m of items) {
    if (m.snmp_profile && (m.component || m.if_index)) continue
    const deviceKey = `${m.agent_id ?? ''}|${m.device}`
    if (m.source === 'gnmi') {
      streamed.set(deviceKey, Math.max(streamed.get(deviceKey) ?? 0, Date.parse(m.last_seen)))
    }
    const base = (key: string): DeviceRow => ({
      key,
      device: m.device,
      deviceName: m.device_name || undefined,
      source: m.source,
      lastSeen: m.last_seen,
      values: {},
      readAt: {},
    })
    if (m.component) {
      const key = JSON.stringify([m.agent_id, m.device, m.source, m.component, m.physical_channel])
      const row = components.get(key) ?? {
        ...base(key),
        component: m.component,
        physicalChannel: m.physical_channel,
      }
      add(row, m)
      components.set(key, row)
    } else if (m.if_index || m.if_name) {
      const known = numbers.get(`${deviceKey}|${m.if_name ?? ''}`)
      const index = m.if_index || (known?.size === 1 ? [...known][0] : '')
      const key = `${deviceKey}|${index}|${m.if_name ?? ''}`
      const row = interfaces.get(key) ?? {
        ...base(key),
        ifIndex: Number(index || 0),
        ifName: m.if_name ?? '',
      }
      add(row, m)
      interfaces.set(key, row)
    } else {
      const row = devices.get(deviceKey) ?? base(deviceKey)
      add(row, m)
      devices.set(deviceKey, row)
    }
  }
  for (const [key, row] of devices) row.streamedAt = streamed.get(key)
  return {
    devices: [...devices.values()].sort(byDevice),
    components: [...components.values()].sort(
      (a, b) =>
        byDevice(a, b) ||
        a.component.localeCompare(b.component) ||
        (a.physicalChannel ?? '').localeCompare(b.physicalChannel ?? '', undefined, {
          numeric: true,
        }),
    ),
    interfaces: sortInterfaces([...interfaces.values()], 'name'),
  }
}
