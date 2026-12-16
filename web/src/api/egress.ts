// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/** One internal destination the tenant's admin approved for alert deliveries. */
export interface EgressAllowEntry {
  id: string
  tenant_id: string
  entry: string
  note: string
  created_by: string
  created_at: string
}

const key = ['egress-allowlist']

export function useEgressAllowlist(enabled = true) {
  return useQuery({
    queryKey: key,
    enabled,
    queryFn: () =>
      apiFetch<{ items: EgressAllowEntry[] }>('/egress-allowlist').then((r) => r.items),
  })
}

/** Approving is audited by the server and needs test.allow_private. */
export function useAddEgressAllowEntry() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (request: { entry: string; note?: string }) =>
      apiFetch<EgressAllowEntry>('/egress-allowlist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useRemoveEgressAllowEntry() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/egress-allowlist/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}
