// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import { formatCurrencyUSD, formatGibibytes } from '../i18n/number'

/**
 * The FinOps cost API (surface: S44). Egress volume × public pricing,
 * attributed per service and team (showback), with chatty cross-AZ pairs,
 * hourly trend, and budget status. Honesty flags matter here more than
 * anywhere: priced=false means volume-only (no invented dollars);
 * zones_mapped=false means locality classes are unknown. Heavy dashboarding
 * is federated to Grafana via the S40 datasource; this view is the summary.
 */

export interface CostAgg {
  bytes: number
  usd: number
  /** How many of the bytes have no price. The dollars are about the rest. */
  unpriced_bytes?: number
}

export interface ChattyPair {
  service: string
  src_zone: string
  dst_zone: string
  class: string
  bytes: number
  usd: number
  chatty: boolean
}

export interface BudgetStatus {
  kind: string
  name: string
  monthly_usd: number
  spent_usd: number
  exceeded: boolean
}

export interface TrendPoint extends CostAgg {
  hour: string
}

export interface CostSummary {
  priced: boolean
  zones_mapped: boolean
  pricing_source?: string
  pricing_as_of?: string
  total_bytes: number
  total_usd: number
  unpriced_bytes?: number
  by_class: Record<string, CostAgg>
  by_service: Record<string, CostAgg>
  by_team: Record<string, CostAgg>
  chatty_pairs: ChattyPair[]
  trend: TrendPoint[]
  budgets: BudgetStatus[]
  /** When this tenant's in-memory accumulation window opened. */
  data_since?: string
}

export interface CostResponse {
  cost_running: boolean
  summary?: CostSummary
}

/** The bytes that have a price. Traffic whose price nobody knows is not free. */
export function pricedBytes(sum: CostAgg): number {
  return sum.bytes - (sum.unpriced_bytes ?? 0)
}

/** All that a summary is about, as one sum. Without prices, none of it has one. */
export function wholeCost(summary: CostSummary): CostAgg {
  return {
    bytes: summary.total_bytes,
    usd: summary.total_usd,
    unpriced_bytes: summary.priced ? summary.unpriced_bytes : summary.total_bytes,
  }
}

export function useCostSummary() {
  return useQuery({
    queryKey: ['cost-summary'],
    queryFn: () => apiFetch<CostResponse>('/cost/summary'),
  })
}

/** A tenant's own cost maps (FX-48), in the PROBECTL_COST_* wire formats. */
export interface TenantCostMaps {
  zones: string
  services: string
  budgets: string
  /** The revision read; 0 when the tenant has set none. */
  revision: number
  updated_at?: string
}

export function useCostMaps() {
  return useQuery({
    queryKey: ['cost-maps'],
    queryFn: () => apiFetch<TenantCostMaps>('/cost/maps'),
  })
}

export function useSaveCostMaps() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (maps: TenantCostMaps) =>
      apiFetch<TenantCostMaps>('/cost/maps', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(maps),
      }),
    onSuccess: (saved) => {
      client.setQueryData(['cost-maps'], saved)
      void client.invalidateQueries({ queryKey: ['cost-summary'] })
    },
  })
}

/** One kind of traffic, billed and measured. */
export interface CostBillClass {
  class: 'internet_egress' | 'inter_region' | 'inter_az'
  billed_gb: number
  billed_cost: number
  measured_gb: number
  /** At the price table's rate; absent without one. */
  measured_cost?: number
  difference_gb: number
  /** Only for a bill in US dollars. */
  difference_cost?: number
  billed_per_gb?: number
  list_per_gb?: number
  both_ends_billed?: boolean
}

export interface CostBillLine {
  name: string
  gb: number
  cost: number
}

/** A cloud provider's bill beside the tenant's stored flows of its month. */
export interface CostBillCheck {
  provider: 'aws' | 'azure' | 'gcp'
  month: string
  currency: string
  lines: number
  network_lines: number
  other_month_lines: number
  measured_from?: string
  measured_until?: string
  zones_mapped: boolean
  pricing_source?: string
  classes: CostBillClass[]
  unmatched: CostBillLine[]
}

/** useBillCheck compares the bill that read returns. */
export function useBillCheck() {
  return useMutation({
    mutationFn: async (read: () => Promise<string>) => {
      const bill = await read()
      return apiFetch<CostBillCheck>('/cost/bill-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bill }),
      })
    },
  })
}

/** gib renders bytes as GiB with sensible precision. */
export function gib(bytes: number, locale?: string): string {
  return formatGibibytes(bytes, locale)
}

/** usd renders dollars. Less than a cent is not nothing, and does not look like it. */
export function usd(v: number, locale?: string): string {
  return v > 0 && v < 0.005 ? `< ${formatCurrencyUSD(0.01, locale)}` : formatCurrencyUSD(v, locale)
}

/** What a sum came to. Zero dollars are only for what costs nothing. */
export function costText(sum: CostAgg, locale?: string): string {
  return sum.bytes === 0 || pricedBytes(sum) > 0 ? usd(sum.usd, locale) : 'no price'
}

/**
 * usdPerGiB renders an effective rate (DPR-183). Egress rates are cents per
 * gibibyte, so the ordinary two-decimal currency format rounds most of them to
 * $0.00 and hides exactly the difference the column exists to show.
 */
export function usdPerGiB(v: number, locale?: string): string {
  return formatCurrencyUSD(v, locale, { minimumFractionDigits: 4, maximumFractionDigits: 4 })
}
