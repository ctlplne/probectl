// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

export interface APIToken {
  id: string
  user_id?: string
  name: string
  scopes?: string[]
  created_at?: string
  last_used_at?: string
  expires_at?: string
  revoked_at?: string
}

/** The one answer that carries the token itself. */
export interface CreatedAPIToken {
  id: string
  name: string
  scopes: string[] | null
  expires_at: string
  token: string
}

export interface CreateAPITokenInput {
  name: string
  expires_in_hours?: number
  /** ["read"], or permission keys; empty is everything the owner may do. */
  scopes?: string[]
}

export function useAPITokens(enabled = true) {
  return useQuery({
    queryKey: ['api-tokens'],
    enabled,
    queryFn: () => apiFetch<{ items: APIToken[] | null }>('/api-tokens').then((r) => r.items ?? []),
  })
}

export function useCreateAPIToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: CreateAPITokenInput) =>
      apiFetch<CreatedAPIToken>('/api-tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['api-tokens'] }),
  })
}

export function useRevokeAPIToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/api-tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['api-tokens'] }),
  })
}
