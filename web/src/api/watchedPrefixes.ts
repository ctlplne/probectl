// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type {
  BGPASPathHistory,
  BGPVisibilityMonitor,
  BGPVisibilityMonitorInput,
  BGPVisibilityMonitorList,
  NetworkNameList,
} from './sdk.gen'

const KEY = ['bgp', 'visibility']

/** The prefixes someone looked up or watches, each with how it looks right now. */
export function useWatchedPrefixes(tenant: string) {
  return useQuery({
    queryKey: [...KEY, tenant],
    queryFn: () => apiFetch<BGPVisibilityMonitorList>('/bgp/visibility'),
    // A first look takes minutes, and a person waits for it.
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => !item.latest) ? 5_000 : 60_000,
  })
}

export function useSaveWatchedPrefix() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: BGPVisibilityMonitorInput) =>
      apiFetch<BGPVisibilityMonitor>('/bgp/visibility', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['public-data'] }) // the first one starts a download
      return client.invalidateQueries({ queryKey: KEY })
    },
  })
}

export function useRemoveWatchedPrefix() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/bgp/visibility/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => client.invalidateQueries({ queryKey: KEY }),
  })
}

/** How the paths to a prefix changed over the last hours, at the own routers and at public collectors. */
export function useRouteChanges(tenant: string, id: string, hours: number, looked: string) {
  return useQuery({
    queryKey: [...KEY, tenant, id, 'changes', hours, looked],
    enabled: looked !== '',
    refetchInterval: 30_000, // an own router tells of a change at once
    queryFn: ({ signal }) => {
      const query = new URLSearchParams({
        limit: '1000',
        from: new Date(Date.now() - hours * 3_600_000).toISOString(),
      })
      return apiFetch<BGPASPathHistory>(
        `/bgp/visibility/${encodeURIComponent(id)}/paths?${query.toString()}`,
        { signal },
      )
    },
  })
}

/** What networks are called, by number. A network without a known name is left out. */
export function useNetworkNames(asns: number[]) {
  const asked = [...new Set(asns)].sort((a, b) => a - b).slice(0, 64)
  return useQuery({
    queryKey: ['network-names', asked],
    enabled: asked.length > 0,
    staleTime: 3_600_000,
    queryFn: async () => {
      const page = await apiFetch<NetworkNameList>(`/opendata/networks?asn=${asked.join(',')}`)
      return new Map(page.items.map((item) => [item.asn, item.name]))
    },
  })
}
