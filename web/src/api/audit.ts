// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery } from '@tanstack/react-query'
import { apiFetch, apiURL } from './client'

export interface AuditEvent {
  seq: number
  actor: string
  action: string
  target?: string
  data?: Record<string, unknown>
  prev_hash?: string
  hash: string
  created_at?: string
}

export interface AuditList {
  items: AuditEvent[]
  next: number
}

export interface AuditVerify {
  ok: boolean
  detail?: string
}

export interface AuditFilters {
  actor?: string
  action?: string
  target?: string
  /** Older than this record; without it, the newest. */
  before?: number
  limit?: number
  /** Also the records of somebody only looking at data. */
  reads?: boolean
}

function paramsFor(filters: AuditFilters): URLSearchParams {
  const q = new URLSearchParams({ order: 'desc' })
  if (filters.before !== undefined && filters.before > 0) q.set('before', String(filters.before))
  if (!filters.reads) q.set('reads', 'false')
  q.set('limit', String(filters.limit ?? 100))
  for (const key of ['actor', 'action', 'target'] as const) {
    const v = filters[key]?.trim()
    if (v) q.set(key, v)
  }
  return q
}

export function auditExportHref(filters: AuditFilters): string {
  const q = paramsFor(filters)
  q.set('export', 'true')
  const suffix = q.toString()
  return suffix ? `${apiURL('/audit')}?${suffix}` : apiURL('/audit')
}

export function useAuditEvents(filters: AuditFilters) {
  const q = paramsFor(filters)
  return useQuery({
    queryKey: ['audit', 'events', q.toString()],
    queryFn: () => apiFetch<AuditList>(`/audit?${q.toString()}`),
  })
}

export function useVerifyAudit() {
  return useMutation({
    mutationFn: () => apiFetch<AuditVerify>('/audit/verify'),
  })
}
