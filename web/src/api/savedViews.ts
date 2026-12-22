// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type { InventorySavedViewInput } from './sdk.gen'

/** The server's own list, so that no page offers to save what would be refused. */
export type SavedViewSurface = InventorySavedViewInput['surface']

export interface SavedInventoryView {
  id: string
  tenant_id: string
  owner_id?: string
  surface: SavedViewSurface
  name: string
  filters: Record<string, string>
  created_at: string
  updated_at: string
}

export interface SavedInventoryViewInput {
  surface: SavedViewSurface
  name: string
  filters: Record<string, string>
}

export interface SavedInventoryViewsResponse {
  items: SavedInventoryView[]
}

function jsonInit(method: string, body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

export function useSavedViews(surface: SavedViewSurface) {
  return useQuery({
    queryKey: ['inventory', 'views', surface],
    queryFn: () => apiFetch<SavedInventoryViewsResponse>(`/inventory/views?surface=${surface}`),
  })
}

export function useCreateSavedView(surface: SavedViewSurface) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (input: Omit<SavedInventoryViewInput, 'surface'>) =>
      apiFetch<SavedInventoryView>('/inventory/views', jsonInit('POST', { ...input, surface })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inventory', 'views', surface] }),
  })
}

export function useDeleteSavedView(surface: SavedViewSurface) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/inventory/views/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['inventory', 'views', surface] }),
  })
}
