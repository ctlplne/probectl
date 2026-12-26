// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import type { DeviceMetricSummary } from '../api/planes'
import { deviceReadings } from '../components/deviceReadings'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'
import { renderApp } from './renderApp'

const minute = 60_000
const at = (ago: number) => new Date(Date.now() - ago).toISOString()

function reading(
  device: string,
  name: string,
  metric: string,
  value: number,
  port?: string,
  ago = 0,
) {
  return {
    id: `${device}-${metric}-${port ?? ''}`,
    device,
    device_name: name,
    agent_id: 'collector-1',
    source: 'snmp',
    metric: `probectl_device_${metric}`,
    value,
    last_seen: at(ago),
    ...(port ? { if_index: String(port.length), if_name: port } : {}),
  }
}

/** Two routers, one of them down, and four ports: busy, failing, idle, and one that went down. */
const items = [
  reading('10.0.0.1', 'edge-1', 'reachable', 1),
  reading('10.0.0.1', 'edge-1', 'uptime_seconds', 90_000),
  reading('10.0.0.1', 'edge-1', 'cpu_utilization', 93),
  reading('10.0.0.1', 'edge-1', 'memory_used_bytes', 2 * 1024 ** 3),
  reading('10.0.0.1', 'edge-1', 'memory_total_bytes', 8 * 1024 ** 3),
  reading('10.0.0.2', 'edge-2', 'reachable', 0),
  reading('10.0.0.2', 'edge-2', 'cpu_utilization', 41, undefined, 20 * minute),
  ...[
    { port: 'wan', up: 1, use: 82, into: 120e6, out: 820e6, errors: 0 },
    { port: 'uplink', up: 1, use: 3, into: 30e6, out: 2e6, errors: 14 },
    { port: 'spare01', up: 1, use: 0, into: 0, out: 0, errors: 0 },
  ].flatMap(({ port, up, use, into, out, errors }) => [
    reading('10.0.0.1', 'edge-1', 'if_oper_status', up, port),
    reading('10.0.0.1', 'edge-1', 'if_speed_mbps', 1000, port),
    reading('10.0.0.1', 'edge-1', 'if_utilization', use, port),
    reading('10.0.0.1', 'edge-1', 'if_in_bits_per_second', into, port),
    reading('10.0.0.1', 'edge-1', 'if_out_bits_per_second', out, port),
    reading('10.0.0.1', 'edge-1', 'if_errors_increase', errors, port),
    reading('10.0.0.1', 'edge-1', 'if_in_octets', 123_456, port),
  ]),
  // It carried traffic ten minutes ago and has been down since.
  reading('10.0.0.1', 'edge-1', 'if_oper_status', 0, 'unplugged'),
  reading('10.0.0.1', 'edge-1', 'if_utilization', 77, 'unplugged', 10 * minute),
  reading('10.0.0.1', 'edge-1', 'if_out_bits_per_second', 770e6, 'unplugged', 10 * minute),
]

function openDevicePage(
  readings: unknown[] = items,
  permissions = ['metrics.read'],
  answer: (path: string, init?: RequestInit) => unknown = () => undefined,
) {
  const fallback = defaultFetch()
  const ranges: string[] = []
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(
      typeof input === 'string' ? input : input instanceof URL ? input : input.url,
      'https://local.invalid',
    )
    const own = answer(pathOf(input), init)
    if (own) return jsonResponse(own)
    if (pathOf(input) === '/v1/device/metrics')
      return jsonResponse({ items: readings, metrics_running: true, effective_limit: 5000 })
    if (pathOf(input) === '/v1/grafana/api/v1/query_range') {
      ranges.push(url.searchParams.get('query') ?? '')
      const end = Number(url.searchParams.get('end'))
      return jsonResponse({
        status: 'success',
        data: {
          result: [
            {
              metric: {},
              values: [
                [end - 1800, '1000000'],
                [end - 900, '5000000'],
              ],
            },
          ],
        },
      })
    }
    return fallback(input, init)
  })
  renderApp('/planes/device', { me: { permissions } })
  return ranges
}

const rowOf = (table: HTMLElement, text: string) => {
  const row = within(table).getByText(text).closest('tr')
  if (!row) throw new Error(`no row for ${text}`)
  return row
}

test('says which devices are up and how loaded they are', async () => {
  openDevicePage()
  const devices = await screen.findByRole('table', { name: 'Device health samples' })
  const up = rowOf(devices, 'edge-1')
  expect(within(up).getByText('Up')).toBeVisible()
  expect(up).toHaveTextContent('93%')
  expect(up).toHaveTextContent('25%')
  expect(up).toHaveTextContent('2 GiB / 8 GiB')
  expect(up).toHaveTextContent('3 of 4')
  expect(up).toHaveTextContent('1d 1h')
  const down = rowOf(devices, 'edge-2')
  expect(within(down).getByText('Down')).toBeVisible()
  // Its processor load is from before it stopped answering.
  expect(down).not.toHaveTextContent('41')
  expect(screen.getByText('1 up')).toBeVisible()
  expect(screen.getByText('1 down')).toBeVisible()
})

// An evaluator read "4 of 13" on a Linux router with four ports: the other nine were tunnels that the kernel had made and
// nobody had ever used (DPR-1385).
test('counts the ports that somebody uses', async () => {
  const never = ['gre0', 'sit0', 'tunl0'].flatMap((port) => [
    reading('10.0.0.1', 'edge-1', 'if_oper_status', 0, port),
    reading('10.0.0.1', 'edge-1', 'if_in_octets', 0, port),
    reading('10.0.0.1', 'edge-1', 'if_out_octets', 0, port),
  ])
  openDevicePage([...items, ...never])
  const devices = await screen.findByRole('table', { name: 'Device health samples' })
  expect(rowOf(devices, 'edge-1')).toHaveTextContent(/3 of 4\s*3 never used/)
})

test('puts the busiest interface first and keeps idle ones out of the way', async () => {
  openDevicePage()
  const table = await screen.findByRole('table', { name: 'Interface traffic' })
  const ports = () =>
    within(table)
      .getAllByRole('row')
      .slice(1)
      .map((row) => within(row).getAllByRole('cell')[1].textContent)
  expect(ports()).toEqual(['wan', 'uplink'])
  expect(rowOf(table, 'wan')).toHaveTextContent('82%')
  expect(rowOf(table, 'wan')).toHaveTextContent('820 Mbps')
  expect(rowOf(table, 'uplink')).toHaveTextContent('14')

  fireEvent.change(screen.getByLabelText('Sort by'), { target: { value: 'errors' } })
  expect(ports()).toEqual(['uplink', 'wan'])

  expect(screen.getByText('Hidden because they are down or carry nothing: 2.')).toBeVisible()
  fireEvent.click(screen.getByRole('button', { name: 'Show them' }))
  expect(ports()).toHaveLength(4)
  // The rate it had before it went down is not what it carries now.
  expect(rowOf(table, 'unplugged')).not.toHaveTextContent('77')

  fireEvent.click(screen.getByRole('button', { name: 'Hide them' }))
  fireEvent.change(screen.getByLabelText('Find an interface or a device'), {
    target: { value: 'spare' },
  })
  expect(ports()).toEqual(['spare01'])
  fireEvent.change(screen.getByLabelText('Find an interface or a device'), {
    target: { value: 'nothing like it' },
  })
  expect(table).toHaveTextContent('No interface or device has that name.')
})

test('charts one interface over the last day', async () => {
  const ranges = openDevicePage()
  fireEvent.click(await screen.findByRole('button', { name: 'Chart of wan on edge-1' }))
  const drawer = await screen.findByRole('dialog', { name: 'wan on edge-1' })
  await waitFor(() => expect(within(drawer).getAllByText(/Traffic on wan/)[0]).toBeInTheDocument())
  expect(ranges.sort()).toEqual(
    ['errors_increase', 'in_bits_per_second', 'out_bits_per_second'].map(
      (metric) => `probectl_device_if_${metric}{device="10.0.0.1",if_name="wan",if_index=~"3|"}`,
    ),
  )
  expect(drawer).toHaveTextContent('5 Mbps')
})

test('without a reading it says how to add a device, once', async () => {
  openDevicePage([])
  expect(await screen.findByText('No device telemetry yet')).toBeVisible()
  expect(screen.getAllByText(/Scan your network under Discover devices/)).toHaveLength(1)
  expect(screen.queryByRole('heading', { name: 'Interfaces' })).not.toBeInTheDocument()
})

test('a device that is polled and streamed has one row for each interface, with the newest reading', async () => {
  const streamed = (metric: string, value: number, ago: number) => ({
    ...reading('10.0.0.1', '', metric, value, undefined, ago),
    source: 'gnmi',
    if_name: 'wan',
  })
  const ranges = openDevicePage([
    ...items.map((one) => ({ ...one, last_seen: at(50_000) })),
    streamed('if_out_bits_per_second', 910e6, 5_000),
    streamed('if_oper_status', 1, 5_000),
    // Older than what the last poll said, so the poll counts.
    streamed('if_in_bits_per_second', 1, 70_000),
  ])
  const table = await screen.findByRole('table', { name: 'Interface traffic' })
  const wan = rowOf(table, 'wan')
  expect(within(table).getAllByText('wan')).toHaveLength(1)
  expect(wan).toHaveTextContent('910 Mbps')
  expect(wan).toHaveTextContent('120 Mbps')
  expect(wan).toHaveTextContent('82%')

  fireEvent.click(within(wan).getByRole('button', { name: /chart/i }))
  await waitFor(() => expect(ranges.length).toBeGreaterThan(0))
  // Its chart takes the polled series and the streamed one, which has no number.
  expect(ranges[0]).toContain('if_name="wan",if_index=~"3|"')
})

test('streaming is turned on and off where the device is listed', async () => {
  let stream: { credential: string; port: number } | undefined
  let login: { name: string; transports: string[] }[] = []
  let linked = false
  const asked: Record<string, unknown>[] = []
  const askedOfFile: Record<string, unknown>[] = []
  openDevicePage(items, ['metrics.read', 'agent.read', 'agent.write'], (path, init) => {
    if (path === '/v1/device-discovery/devices')
      return {
        items: [
          {
            job_id: 'job-1',
            collector_id: 'collector-1',
            address: '10.0.0.1',
            device: { address: '10.0.0.1' },
            decision: 'approved',
            first_seen_at: at(0),
            last_seen_at: at(0),
            stream,
          },
        ],
      }
    if (path === '/v1/device-discovery/collectors')
      return {
        items: [
          {
            id: 'collector-1',
            name: 'routers',
            hostname: 'r',
            linked,
            credentials: [{ name: 'community', transports: ['snmpv2c'] }, ...login],
          },
        ],
      }
    if (path === '/v1/device-discovery/jobs/job-1/stream') {
      const body = JSON.parse(String(init?.body)) as { credential: string; port: number }
      asked.push(body)
      stream = body.credential ? body : undefined
      return { streaming: Boolean(stream) }
    }
    if (path === '/v1/device-discovery/devices/stream') {
      askedOfFile.push(JSON.parse(String(init?.body)) as Record<string, unknown>)
      return { streaming: true }
    }
    return undefined
  })
  const devices = await screen.findByRole('table', { name: 'Device health samples' })
  const turnOn = async (device: string) => {
    fireEvent.click(await within(devices).findByRole('button', { name: `Actions for ${device}` }))
    fireEvent.click(screen.getByRole('menuitem', { name: 'Turn on streaming' }))
    return screen.findByRole('dialog', { name: `Stream telemetry from ${device}` })
  }
  // The collector takes no work from the console: the lines for its file are here.
  const own = await turnOn('edge-2')
  expect(await within(own).findByLabelText("Lines for the collector's file")).toHaveTextContent(
    '- address: "10.0.0.2"',
  )
  expect(within(own).queryByRole('button', { name: 'Start streaming' })).toBeNull()
  fireEvent.click(within(own).getByRole('button', { name: 'Close dialog' }))
  linked = true

  // Without a user name and a password on the collector there is nothing to choose.
  const without = await turnOn('edge-1')
  expect(await within(without).findByText(/routers has no login for this yet/)).toBeInTheDocument()
  expect(within(without).getByLabelText('Login for the collector')).toHaveTextContent(
    'PROBECTL_DEVICE_CRED_GNMI_PASSWORD=',
  )
  expect(within(without).getByRole('button', { name: 'Start streaming' })).toBeDisabled()
  fireEvent.click(within(without).getByRole('button', { name: 'Close dialog' }))

  login = [{ name: 'reader', transports: ['gnmi'] }]
  const dialog = await turnOn('edge-1')
  const credential = await within(dialog).findByLabelText<HTMLSelectElement>('Credential')
  expect([...credential.options].map((option) => option.text)).toEqual(['reader'])
  const port = within(dialog).getByLabelText('Port of the device for streaming (gNMI)')
  expect(port).toHaveDisplayValue('9339, the usual one')
  fireEvent.change(port, { target: { value: '6030' } })
  expect(port).toHaveDisplayValue('6030, as on Arista EOS')
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start streaming' }))
  await waitFor(() =>
    expect(asked).toEqual([{ address: '10.0.0.1', credential: 'reader', port: 6030 }]),
  )
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  expect(await screen.findByText('edge-1 is asked to stream')).toBeInTheDocument()
  // Until its first reading arrives, the row says what it waits for.
  expect(await within(devices).findByText('Waiting for its stream')).toBeInTheDocument()

  await waitFor(() => {
    fireEvent.click(within(devices).getByRole('button', { name: 'Actions for edge-1' }))
    expect(screen.getByRole('menuitem', { name: 'Stop streaming' })).toBeVisible()
  })
  fireEvent.click(screen.getByRole('menuitem', { name: 'Stop streaming' }))
  await waitFor(() => expect(asked[1]).toEqual({ address: '10.0.0.1', credential: '' }))
  expect(await screen.findByText('edge-1 is only polled again')).toBeInTheDocument()

  // A device of the collector's own file has the same switch, and nobody edits the file.
  const listed = await turnOn('edge-2')
  const at7000 = await within(listed).findByLabelText('Port of the device for streaming (gNMI)')
  fireEvent.change(at7000, { target: { value: 'other' } })
  fireEvent.change(within(listed).getByLabelText('Number of the port'), {
    target: { value: '7000' },
  })
  fireEvent.click(within(listed).getByRole('button', { name: 'Start streaming' }))
  await waitFor(() =>
    expect(askedOfFile).toEqual([
      { collector_id: 'collector-1', address: '10.0.0.2', credential: 'reader', port: 7000 },
    ]),
  )
  expect(asked).toHaveLength(2)
})

test('a device that sends by itself is called streaming, until it goes silent', () => {
  const now = Date.now()
  const sample = (source: string, secondsAgo: number) => ({
    metric: 'probectl.device.if_in_octets',
    agent_id: 'collector-1',
    device: '10.0.0.1',
    source,
    if_name: 'eth0',
    value: 1,
    last_seen: new Date(now - secondsAgo * 1000).toISOString(),
  })
  const uptime = { ...sample('snmp', 0), metric: 'probectl.device.uptime_seconds', if_name: '' }
  const [polled] = deviceReadings([uptime, sample('snmp', 0)] as DeviceMetricSummary[]).devices
  expect(polled.streamedAt).toBeUndefined()
  const [streams] = deviceReadings([
    uptime,
    sample('gnmi', 60),
    sample('gnmi', 30),
  ] as DeviceMetricSummary[]).devices
  expect(streams.streamedAt).toBe(now - 30_000)
})
