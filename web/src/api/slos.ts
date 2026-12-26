// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import { formatRatioPercent } from '../i18n/number'

/** With fewer results the server gives no verdict: MinEvents in internal/slo/engine.go. */
export const MIN_EVENTS = 50

/**
 * The SLO API (surface: S45). OpenSLO-defined SLIs tracked per tenant:
 * attainment vs objective, error budget remaining, and the multi-window
 * burn rates (Google SRE method) with per-window firing state. cold_start
 * means the SLO lacks enough history to judge — honesty, not health.
 */

export interface BurnRate {
  window: string
  long: string
  short: string
  burn: number
  limit: number
  firing: boolean
}

/** What feeds an SLO: one of the tenant's tests (probe), or counters its own
 *  senders write to the metric store (metric), as canonical selectors. */
export interface SLOIndicator {
  kind: 'probe' | 'metric'
  canary_type?: string
  target?: string
  test_id?: string
  good?: string
  bad?: string
  total?: string
}

export interface SLOStatus {
  name: string
  /** deployment: from PROBECTL_SLO_DIR; tenant: authored by this tenant (editable). */
  source?: 'deployment' | 'tenant'
  display_name?: string
  service: string
  team?: string
  description?: string
  objective: number
  window: string
  attainment: number
  error_budget_remaining: number
  total_events: number
  cold_start: boolean
  burn_rates: BurnRate[]
  indicator?: SLOIndicator
}

export interface SLOsResponse {
  slo_running: boolean
  items: SLOStatus[]
  /** When this tenant's in-memory evaluation window opened. */
  data_since?: string
}

export function useSLOs() {
  return useQuery({
    queryKey: ['slos'],
    queryFn: () => apiFetch<SLOsResponse>('/slos'),
  })
}

/** One tenant-authored OpenSLO definition (FX-48). */
export interface SLODefinition {
  name: string
  /** The canonical OpenSLO v1 YAML the control plane stored. */
  document: string
  revision: number
  created_at: string
  updated_at: string
}

const definitionsKey = ['slo-definitions']

export function useSLODefinition(name: string | null) {
  return useQuery({
    queryKey: [...definitionsKey, name],
    queryFn: () => apiFetch<SLODefinition>(`/slos/definitions/${encodeURIComponent(name ?? '')}`),
    enabled: name !== null,
  })
}

/** Writes refresh both the definitions and the statuses the engine reports. */
function useSLOWrite<T, R>(write: (input: T) => Promise<R>) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: write,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: definitionsKey })
      void client.invalidateQueries({ queryKey: ['slos'] })
    },
  })
}

export function useCreateSLO() {
  return useSLOWrite((document: string) =>
    apiFetch<SLODefinition>('/slos/definitions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ document }),
    }),
  )
}

export function useUpdateSLO() {
  return useSLOWrite((input: { name: string; document: string; revision: number }) =>
    apiFetch<SLODefinition>(`/slos/definitions/${encodeURIComponent(input.name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ document: input.document, revision: input.revision }),
    }),
  )
}

export function useDeleteSLO() {
  return useSLOWrite((name: string) =>
    apiFetch<void>(`/slos/definitions/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  )
}

/** The fields every quick form shares. */
interface SLOFormBase {
  name: string
  displayName: string
  service: string
  team: string
  /** Why it matters, such as what a miss costs. */
  description: string
  objectivePercent: number
  window: string
}

/** The quick form's fields, turned into one OpenSLO v1 document. */
export interface SLOFormInput extends SLOFormBase {
  testId: string
  canaryType: string
}

/** The counters form (FX-48, F42): failed or successful events over all
 *  events, each a series selector over the tenant's own counters. */
export interface MetricSLOFormInput extends SLOFormBase {
  count: 'bad' | 'good'
  part: string
  total: string
}

function sloDocument(input: SLOFormBase, indicator: string, ratioMetric: object): string {
  const labels = input.team.trim() ? { team: input.team.trim() } : undefined
  return JSON.stringify({
    apiVersion: 'openslo/v1',
    kind: 'SLO',
    metadata: {
      name: input.name.trim(),
      ...(input.displayName.trim() ? { displayName: input.displayName.trim() } : {}),
      ...(labels ? { labels } : {}),
    },
    spec: {
      ...(input.description.trim() ? { description: input.description.trim() } : {}),
      service: input.service.trim(),
      indicator: { metadata: { name: `${input.name.trim()}-${indicator}` }, spec: { ratioMetric } },
      timeWindow: [{ duration: input.window, isRolling: true }],
      budgetingMethod: 'Occurrences',
      objectives: [{ target: Math.round(input.objectivePercent * 1000) / 100000 }],
    },
  })
}

export function openSLODocument(input: SLOFormInput): string {
  const selector = { canary_type: input.canaryType, test_id: input.testId }
  return sloDocument(input, 'success', {
    good: { metricSource: { type: 'probectl', spec: { ...selector, outcome: 'success' } } },
    total: { metricSource: { type: 'probectl', spec: selector } },
  })
}

export function metricSLODocument(input: MetricSLOFormInput): string {
  const source = (query: string) => ({
    metricSource: { type: 'prometheus', spec: { query: query.trim() } },
  })
  return sloDocument(input, input.count === 'bad' ? 'errors' : 'successes', {
    counter: true,
    [input.count]: source(input.part),
    total: source(input.total),
  })
}

/** pct renders a ratio as a percentage with SLO-grade precision. */
export function pct(v: number, locale?: string): string {
  const digits = v >= 0.999 ? 3 : 2
  return formatRatioPercent(v, locale, {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  })
}
