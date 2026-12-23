// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { apiFetch } from './client'

/**
 * The collective internet-outage API (surface: S47a). External events come
 * from opt-in public feeds (IODA / Cloudflare Radar) and are annotated with
 * THIS tenant's affected tests; vantage events are detected from the
 * tenant's own synthetic results. coverage_notes is the honesty contract:
 * your vantage points + open data — not a global probe fleet.
 */

export type OutageScopeKind = 'asn' | 'country' | 'region' | 'unknown'

export interface OutageScope {
  kind: OutageScopeKind
  code: string
  name?: string
}

export interface AffectedTest {
  canary_type: string
  target: string
  failures: number
  last_failure: string
}

export interface OutageEvent {
  id: string
  source: 'ioda' | 'cloudflare_radar' | 'vantage'
  scope: OutageScope
  severity: 'info' | 'warning' | 'critical'
  confidence: number
  title: string
  summary?: string
  start: string
  end?: string
  evidence_url?: string
  ongoing: boolean
  tested?: boolean
  evidence_stale?: boolean
  affected_tests?: AffectedTest[]
}

export interface FeedHealth {
  name: string
  status: 'ok' | 'failed' | 'pending'
  last_success?: string
  last_error?: string
  events: number
  license: string
  attribution?: string
  commercial_use: string
  url: string
}

/** A network or country that your tests reach. */
export interface TestedScope {
  scope: OutageScope
  targets: number
  failing: number
  /** The id of an outage that a public source reports there right now. */
  reported?: string
}

export interface OutagesResponse {
  outage_running: boolean
  feeds_enabled?: boolean
  scope_resolution?: boolean
  tested?: TestedScope[]
  events?: OutageEvent[]
  events_total?: number
  vantage_events?: OutageEvent[]
  feeds?: FeedHealth[]
  coverage_notes?: string[]
}

export interface OutageQuestion {
  /** Part of a network's or country's name, or its code. */
  q: string
  /** Only what is still going on. */
  ongoing: boolean
}

export function useOutages(ask: OutageQuestion) {
  const query = new URLSearchParams({ ongoing: String(ask.ongoing), limit: '50' })
  if (ask.q) query.set('q', ask.q)
  return useQuery({
    queryKey: ['outages', ask.q, ask.ongoing],
    queryFn: ({ signal }) => apiFetch<OutagesResponse>(`/outages?${query.toString()}`, { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  })
}
