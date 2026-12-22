// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/** A kind of detection, a target, or a kind on a target that this tenant does
 *  not want to hear about. An absent kind or target means every one. */
export interface DetectionMute {
  id: string
  kind?: string
  target?: string
  reason: string
  created_by: string
  created_at: string
  expires_at?: string
}

export type DetectionMuteInput = Pick<DetectionMute, 'kind' | 'target' | 'reason' | 'expires_at'>

const key = ['threat', 'mutes']

export function useDetectionMutes() {
  return useQuery({
    queryKey: key,
    queryFn: () => apiFetch<{ items: DetectionMute[] }>('/threat/mutes'),
    refetchInterval: 60_000,
  })
}

export function useMuteDetections() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: DetectionMuteInput) =>
      apiFetch<DetectionMute>('/threat/mutes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useUnmuteDetections() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/threat/mutes/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}
