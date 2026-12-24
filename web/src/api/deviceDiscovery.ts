// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/** Device discovery from the console (blind test G3). */
export interface DeviceCollector {
  id: string
  name: string
  hostname: string
  last_seen_at?: string
  /** It has asked this server for work, so a scan can run on it. */
  linked: boolean
  /** The credentials it has, by name. Never a secret. Absent when it has not said. */
  credentials?: NamedCredential[]
}

export interface NamedCredential {
  name: string
  transports: ('snmpv2c' | 'snmpv3' | 'gnmi')[]
}

export interface DiscoveryCredential {
  name: string
  transport: 'snmpv2c' | 'snmpv3'
  port?: number
}

export type DiscoveryStatus = 'queued' | 'running' | 'review' | 'failed'

export interface DiscoveryJob {
  id: string
  tenant_id: string
  collector_id: string
  name: string
  ranges: string[]
  credentials: DiscoveryCredential[]
  rescan_hours: number
  status: DiscoveryStatus
  last_error?: string
  next_run_at?: string
  started_at?: string
  finished_at?: string
  created_at: string
  /** Devices the job's scans found. */
  answered: number
  /** Found devices still waiting for an approve or ignore decision. */
  pending: number
}

/** How many addresses a scan asks: the first and the last of a CIDR name the network itself. */
export function askedAddresses(ranges: string[]): number {
  return ranges.reduce((sum, range) => {
    const bits = Number(range.split('/')[1] ?? 32)
    const all = 2 ** (32 - bits)
    return sum + (bits <= 30 ? all - 2 : all)
  }, 0)
}

export interface DiscoveredDevice {
  address: string
  sys_name?: string
  sys_descr?: string
  role?: string
  confidence?: number
  credential?: string
  transport?: string
}

export interface DiscoveryResult {
  job_id: string
  address: string
  device: DiscoveredDevice
  decision: 'pending' | 'approved' | 'ignored'
  first_seen_at: string
  last_seen_at: string
  decided_at?: string
  /** Set while the collector streams the device's counters besides polling it. */
  stream?: { credential: string; port: number }
}

/** A device that was added from a scan, and the collector that reads it. */
export interface MonitoredDevice extends DiscoveryResult {
  collector_id: string
}

export interface DiscoveryJobView {
  job: DiscoveryJob
  results: DiscoveryResult[]
}

export interface DiscoveryJobRequest {
  name: string
  collector_id: string
  ranges: string[]
  credentials: DiscoveryCredential[]
  rescan_hours: number
}

const key = ['device-discovery']
const busy = (jobs: DiscoveryJob[] | undefined) =>
  (jobs ?? []).some((j) => j.status === 'queued' || j.status === 'running')

export function useDeviceCollectors() {
  return useQuery({
    queryKey: [...key, 'collectors'],
    queryFn: () =>
      apiFetch<{ items: DeviceCollector[] }>('/device-discovery/collectors').then((r) => r.items),
    // Someone who is told to give a collector a login does it now, and looks here for its name.
    refetchOnMount: 'always',
    refetchInterval: 15_000,
  })
}

export function useDiscoveryJobs() {
  return useQuery({
    queryKey: [...key, 'jobs'],
    queryFn: () =>
      apiFetch<{ items: DiscoveryJob[] }>('/device-discovery/jobs').then((r) => r.items),
    // Follow a scan while the collector runs it.
    refetchInterval: (query) => (busy(query.state.data) ? 5_000 : false),
  })
}

export function useDiscoveryJob(id: string | undefined) {
  const jobID = id ?? ''
  return useQuery({
    queryKey: [...key, 'job', jobID],
    enabled: jobID !== '',
    queryFn: () =>
      apiFetch<DiscoveryJobView>(`/device-discovery/jobs/${encodeURIComponent(jobID)}`),
    refetchInterval: (query) => (query.state.data && busy([query.state.data.job]) ? 5_000 : false),
  })
}

export function useCreateDiscoveryJob() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: DiscoveryJobRequest) =>
      apiFetch<DiscoveryJob>('/device-discovery/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useRunDiscoveryJob() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<DiscoveryJob>(`/device-discovery/jobs/${encodeURIComponent(id)}/run`, {
        method: 'POST',
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useReviewDiscoveryJob() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, approve, ignore }: { id: string; approve: string[]; ignore: string[] }) =>
      apiFetch<{ changed: number }>(`/device-discovery/jobs/${encodeURIComponent(id)}/review`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ approve, ignore }),
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useDeleteDiscoveryJob() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/device-discovery/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useMonitoredDevices(enabled = true) {
  return useQuery({
    queryKey: ['device-discovery', 'devices'],
    enabled,
    queryFn: () =>
      apiFetch<{ items: MonitoredDevice[] }>('/device-discovery/devices').then((r) => r.items),
  })
}

/** Turns streaming on with a credential, or off without one. */
export function useStreamDevice() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ jobID, collectorID, ...body }: StreamDeviceInput) =>
      jobID
        ? apiFetch<{ streaming: boolean }>(
            `/device-discovery/jobs/${encodeURIComponent(jobID)}/stream`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body),
            },
          )
        : apiFetch<{ streaming: boolean }>('/device-discovery/devices/stream', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ collector_id: collectorID, ...body }),
          }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['device-discovery'] }),
  })
}

export interface StreamDeviceInput {
  /** The scan that the device was added from; without one, its collector's own file lists it. */
  jobID?: string
  collectorID: string
  address: string
  credential: string
  port?: number
}

/** A device this old has stopped sending, so a scan that finds it is news again. */
const STILL_SENDING_MS = 15 * 60 * 1000

/** The addresses of the devices that send data now, also those from a collector's own settings. */
export function useMonitoredAddresses() {
  return useQuery({
    queryKey: ['devices', 'monitored'],
    queryFn: ({ signal }) =>
      apiFetch<{ items: { address?: string; last_seen?: string }[] }>('/devices?limit=500', {
        method: 'GET',
        signal,
      }),
    select: ({ items }) =>
      new Set(
        items
          .filter((one) => Date.now() - Date.parse(one.last_seen ?? '') < STILL_SENDING_MS)
          .map((one) => one.address),
      ),
  })
}
