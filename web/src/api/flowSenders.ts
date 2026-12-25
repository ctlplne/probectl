// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type { FlowTopResponse } from './planes'

/** A router whose flow the tenant's collectors take. */
export interface FlowSender {
  address: string
  name: string
  site?: string
  created_at: string
  updated_at: string
}

/** Where a router can send to. */
export interface FlowCollector {
  id: string
  name: string
  hostname: string
  last_seen_at?: string
  addresses: string[]
  listeners: { protocol: 'netflow' | 'ipfix' | 'sflow'; port: number }[]
  /** False: it takes flow only from the addresses in its own file. */
  takes_list: boolean
}

export interface FlowSendersResponse {
  items: FlowSender[]
  collectors: FlowCollector[]
  /** False when the message bus is in the control plane's own memory, where no collector reaches it. */
  takes_collectors?: boolean
}

export interface FlowSenderInput {
  address: string
  name: string
  site: string
}

const KEY = ['flows', 'senders']

export function useFlowSenders(enabled = true) {
  return useQuery({
    queryKey: KEY,
    queryFn: () => apiFetch<FlowSendersResponse>('/flow-senders'),
    refetchInterval: 30_000,
    enabled,
  })
}

export function useSaveFlowSender() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ address, name, site }: FlowSenderInput) =>
      apiFetch<FlowSender>(`/flow-senders/${encodeURIComponent(address)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, site }),
      }),
    // Traffic by router and by site uses these names.
    onSuccess: () => void client.invalidateQueries({ queryKey: ['flows'] }),
  })
}

export function useRemoveFlowSender() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (address: string) =>
      apiFetch<void>(`/flow-senders/${encodeURIComponent(address)}`, { method: 'DELETE' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['flows'] }),
  })
}

/** What has arrived from one router in the last quarter hour, asked until it has. */
export function useFirstFlow(address: string | undefined) {
  return useQuery({
    queryKey: ['flows', 'first', address],
    enabled: Boolean(address),
    retry: false,
    refetchInterval: (query) => (query.state.data?.items.length ? false : 5_000),
    queryFn: () => {
      const params = new URLSearchParams({
        by: 'exporter',
        window: '15m',
        bucket: '15m',
        limit: '1',
      })
      params.append('filter', `exporter:${address}`)
      return apiFetch<FlowTopResponse>(`/flows/top?${params.toString()}`)
    },
  })
}
