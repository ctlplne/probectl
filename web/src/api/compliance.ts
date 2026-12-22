// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/**
 * The compliance / segmentation-validation API (surface: S46). Verdicts are
 * over OBSERVED traffic only: "violation" (forbidden traffic seen, with flow
 * evidence), "observed_clean" (zone traffic seen, none in the forbidden
 * scope), "not_observed" (nothing seen — explicitly NOT proof of isolation).
 * The coverage block is the never-overclaim contract; the evidence export is
 * hash-chained and audit-grade.
 */

export type Verdict = 'violation' | 'observed_clean' | 'not_observed'

export interface ViolationSample {
  src: string
  dst: string
  dst_port: number
  bytes: number
  source: string
  at: string
  /** Set on a sample rebuilt from stored flows after a restart: the flow records it stands for. */
  flows?: number
}

export interface RuleResult {
  policy: string
  rule_id: string
  description?: string
  from: string
  to: string
  ports: string
  frameworks?: Record<string, string>
  verdict: Verdict
  violations: number
  observed_pairs: number
  samples?: ViolationSample[]
  first_violated?: string
  last_violated?: string
}

export interface ComplianceCoverage {
  flow_observed: boolean
  ebpf_observed: boolean
  observations: number
  zones_seen: number
  zones_total: number
  notes: string[]
}

export interface ComplianceResponse {
  compliance_running: boolean
  items: RuleResult[]
  coverage?: ComplianceCoverage
}

interface ComplianceWireResponse {
  compliance_running: boolean
  items?: RuleResult[] | null
  coverage?: (Omit<ComplianceCoverage, 'notes'> & { notes?: string[] | null }) | null
}

export function normalizeComplianceResponse(response: ComplianceWireResponse): ComplianceResponse {
  return {
    ...response,
    items: response.items ?? [],
    coverage: response.coverage
      ? {
          ...response.coverage,
          notes: response.coverage.notes ?? [],
        }
      : undefined,
  }
}

export function useCompliance() {
  return useQuery({
    queryKey: ['compliance'],
    queryFn: async () =>
      normalizeComplianceResponse(await apiFetch<ComplianceWireResponse>('/compliance')),
  })
}

/** A segmentation policy that this tenant declared. */
export interface SegmentationPolicy {
  name: string
  zones: { name: string; cidrs: string[] }[]
  rules: {
    id: string
    description?: string
    from: string
    to: string
    bidirectional?: boolean
    /** Forbidden destination ports; none means all. */
    ports?: number[]
    frameworks?: Record<string, string>
  }[]
}

export interface SegmentationPolicyRecord {
  name: string
  policy: SegmentationPolicy
  revision: number
  created_at: string
  updated_at: string
}

export interface SegmentationPolicyList {
  items: SegmentationPolicyRecord[]
}

export function useSegmentationPolicies() {
  return useQuery({
    queryKey: ['segmentation-policies'],
    queryFn: () => apiFetch<SegmentationPolicyList>('/compliance/policies'),
  })
}

function useSegmentationWrite<Input>(write: (input: Input) => Promise<unknown>) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: write,
    onSuccess: () =>
      Promise.all([
        client.invalidateQueries({ queryKey: ['segmentation-policies'] }),
        client.invalidateQueries({ queryKey: ['compliance'] }),
      ]),
  })
}

/** useSaveSegmentationPolicy creates a policy, or replaces the revision that was read. */
export function useSaveSegmentationPolicy() {
  return useSegmentationWrite((input: { policy: SegmentationPolicy; revision?: number }) => {
    const request = {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    }
    return input.revision === undefined
      ? apiFetch<SegmentationPolicyRecord>('/compliance/policies', { method: 'POST', ...request })
      : apiFetch<SegmentationPolicyRecord>(
          `/compliance/policies/${encodeURIComponent(input.policy.name)}`,
          { method: 'PUT', ...request },
        )
  })
}

export function useDeleteSegmentationPolicy() {
  return useSegmentationWrite((name: string) =>
    apiFetch<void>(`/compliance/policies/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  )
}
