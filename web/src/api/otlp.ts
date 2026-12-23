// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/**
 * OpenTelemetry coming in: the tokens that let a tenant's own apps and collectors
 * send, the ports the server listens on, and the newest of what arrived.
 */

export interface OTLPToken {
  id: string
  name: string
  created_at: string
  last_used_at?: string | null
  revoked_at?: string | null
}

export interface OTLPTokenList {
  items: OTLPToken[]
  /** The ports that take OpenTelemetry data; both absent when none does. */
  receiver: { http_port?: number; grpc_port?: number }
}

export interface OTLPTokenCreated {
  id: string
  name: string
  /** Shown once. */
  token: string
}

export interface OTLPSpan {
  trace_id: string
  span_id: string
  name: string
  service: string
  start: string
  /** Nanoseconds. */
  duration: number
  status_code: string
}

export function useOTLPTokens(enabled: boolean) {
  return useQuery({
    queryKey: ['otlp-tokens'],
    queryFn: () => apiFetch<OTLPTokenList>('/otlp-tokens'),
    enabled,
  })
}

export function useLatestSpans(enabled: boolean) {
  return useQuery({
    queryKey: ['otlp-spans'],
    queryFn: () => apiFetch<{ spans: OTLPSpan[] }>('/otlp/traces?limit=5'),
    enabled,
    refetchInterval: 15_000,
  })
}

export function useCreateOTLPToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (name: string) =>
      apiFetch<OTLPTokenCreated>('/otlp-tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name }),
      }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['otlp-tokens'] }),
  })
}

export function useRevokeOTLPToken() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/otlp-tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['otlp-tokens'] }),
  })
}

/** Where the tenant's test results go, as OpenTelemetry metrics. */
export interface OTLPExport {
  configured: boolean
  endpoint?: string
  /** The header that the receiver knows the tenant by. Its value never comes back. */
  header?: string
  has_secret: boolean
  enabled: boolean
  last_sent_at?: string
  failed_at?: string
  problem?: string
  updated_at?: string
}

export interface OTLPExportInput {
  endpoint: string
  header?: string
  /** Left out, the stored one stays. */
  secret?: string
  enabled: boolean
}

export interface OTLPExportTest {
  accepted: boolean
}

const exportKey = ['otlp-export']

export function useOTLPExport(enabled: boolean) {
  return useQuery({
    queryKey: exportKey,
    queryFn: () => apiFetch<OTLPExport>('/otlp-export'),
    enabled,
    refetchInterval: 30_000,
  })
}

export function useSaveOTLPExport() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: OTLPExportInput) =>
      apiFetch<OTLPExport>('/otlp-export', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: (saved) => client.setQueryData(exportKey, saved),
  })
}

export function useTestOTLPExport() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => apiFetch<OTLPExportTest>('/otlp-export/test', { method: 'POST' }),
    onSettled: () => client.invalidateQueries({ queryKey: exportKey }),
  })
}

export function useDeleteOTLPExport() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => apiFetch<void>('/otlp-export', { method: 'DELETE' }),
    onSuccess: () => client.invalidateQueries({ queryKey: exportKey }),
  })
}
