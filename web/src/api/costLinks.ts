// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type { CostLink, CostLinkList, CostLinkRequest } from './sdk.gen'

export type { CostLink, CostLinkMonth, CostLinkRequest } from './sdk.gen'

const key = ['cost', 'links']

/** The links that the tenant pays for by the Mbps, and what each cost. */
export function useCostLinks(enabled: boolean) {
  return useQuery({
    queryKey: key,
    enabled,
    queryFn: () => apiFetch<CostLinkList>('/cost/links'),
  })
}

/** Adds a price, or replaces the one with this id. */
export function useSaveCostLink() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, link }: { id?: string; link: CostLinkRequest }) => {
      const init = { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(link) }
      return id
        ? apiFetch<CostLink>(`/cost/links/${encodeURIComponent(id)}`, { method: 'PUT', ...init })
        : apiFetch<CostLink>('/cost/links', { method: 'POST', ...init })
    },
    onSuccess: () => client.invalidateQueries({ queryKey: key }),
  })
}

export function useDeleteCostLink() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/cost/links/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => client.invalidateQueries({ queryKey: key }),
  })
}
