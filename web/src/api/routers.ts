// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type { BGPRouteList, BGPRouterList } from './sdk.gen'

const KEY = ['bgp', 'routers']

/** The tenant's own routers that tell their routes, and their neighbors. */
export function useRouters(tenant: string, waiting = false) {
  return useQuery({
    queryKey: [...KEY, tenant],
    queryFn: () => apiFetch<BGPRouterList>('/bgp/routers'),
    refetchInterval: waiting ? 2_000 : 30_000, // somebody who connects one waits for it
  })
}

/** What the routers know about a network right now. */
export function useRoutesTo(tenant: string, network: string) {
  return useQuery({
    queryKey: [...KEY, tenant, 'to', network],
    queryFn: () => apiFetch<BGPRouteList>(`/bgp/routes?network=${encodeURIComponent(network)}`),
    refetchInterval: 10_000, // during a hijack the question is whether it is still so
  })
}

/** The routes that break the signed route origins. */
export function useInvalidRoutes(tenant: string) {
  return useQuery({
    queryKey: [...KEY, tenant, 'invalid'],
    queryFn: () => apiFetch<BGPRouteList>('/bgp/routes?rpki=invalid'),
    refetchInterval: 60_000,
  })
}

export function useRemoveRouter() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/bgp/routers/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['bgp', 'visibility'] }) // what it found is over
      return client.invalidateQueries({ queryKey: KEY })
    },
  })
}
