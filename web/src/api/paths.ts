// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch, ApiError } from './client'
import type { EntityPathHop, EntityPathResult } from './sdk.gen'

export interface MPLSLabel {
  label: number
  tc: number
  s: boolean
  ttl: number
}

/** Who holds a public responder's address, from the deployment's open-data
 * sources. Attached when the path is served; absent for private hops. */
export interface HopNetwork {
  asn?: number
  name?: string
  prefix?: string
  country?: string
  ixp?: string
  sources?: string[]
}

export interface HopNode {
  ip: string
  sent: number
  received: number
  loss_ratio: number
  rtt_min_ms: number
  rtt_avg_ms: number
  rtt_max_ms: number
  mpls?: MPLSLabel[]
  quoted_ttl?: number
  /** TOS byte (DSCP in its top six bits) of the probe as this router got it,
   * from its quote; a DSCP that differs from the path's probe_dscp means the
   * network re-marked the probe on the way. */
  quoted_tos?: number
  /** The probe's source address as this router got it; one that differs from
   * what earlier hops got means a NAT translated it in between. */
  quoted_source?: string
  /** Share of probes lost here AND still lost at every later hop on the same
   * flows (loss that carries toward the destination). A router that only
   * rate-limits its own replies has loss_ratio but no forwarding loss.
   * Absent on rounds stored before it was computed. */
  forwarding_loss_ratio?: number
  network?: HopNetwork
  /** Reverse-DNS name, when the deployment turned reverse lookups on. */
  hostname?: string
  /** Present only when the server enriched the hop from an operator-supplied
   * GeoIP source; private/unresolved responders carry no location. */
  geo?: { lat: number; lon: number; city?: string; country?: string; source?: string }
}

export interface Hop {
  ttl: number
  nodes: HopNode[]
}

export interface Link {
  ttl: number
  from: string
  to: string
}

export interface MPLSInference extends Link {
  from_quoted_ttl: number
  to_quoted_ttl: number
  method: 'quoted_ttl'
}

export interface PathMeasurementFidelity {
  version: 1
  probe_transport: 'icmp' | 'tcp' | 'mixed'
  acquisition_mode: 'raw_icmp' | 'icmp_datagram' | 'tcp_connect_raw_icmp' | 'tcp_connect' | 'mixed'
  timing_source: 'application_monotonic' | 'mixed'
  hop_visibility: 'full' | 'destination_only' | 'mixed'
  kernel_timestamping: boolean
  hardware_timestamping: boolean
}

export interface Path {
  target: string
  target_ip: string
  mode: string
  max_hops: number
  trace_count: number
  destination_reached: boolean
  /** Absent only for snapshots written before the fidelity receipt shipped. */
  measurement_fidelity?: PathMeasurementFidelity
  /**
   * Where the trace ran from: the control-plane host, or `agent:<id>` for a
   * path an agent traced from its own network (blind test G1).
   */
  vantage: 'control_plane' | `agent:${string}`
  hops: Hop[]
  links: Link[]
  inferred_mpls?: MPLSInference[]
  /** The DSCP the probes left with, on traces whose routers' quotes show. */
  probe_dscp?: number
  /** What one path-MTU probe learned, where the tracer could send it. */
  mtu?: PathMTU
}

/** Don't-Fragment probes from 1500 bytes down to each next-hop MTU a router
 * reported with "fragmentation needed". */
export interface PathMTU {
  /** Largest probe the target answered; 0 when none did. */
  bytes: number
  reached: boolean
  /** Routers that refused a probe as too big; mtu 0 when one named none. */
  drops?: { ip: string; mtu: number }[]
  /** The vantage's own link MTU, when below 1500: the probes started there. */
  link_mtu?: number
}

export interface PathSnapshot {
  id: string
  observed_at: string
  path: Path
}

export interface PathHistoryOptions {
  from?: string
  to?: string
  roundIds?: string[]
  /** control_plane (default) or agent:<id>. */
  vantage?: string
}

export type PathEntityHop = EntityPathHop
export type PathEntityResult = EntityPathResult

/** Current identity join for the latest raw path. Server checks test, entity
 * and every returned evidence source permission independently. */
export function usePathEntities(
  testId: string | undefined,
  tenantID: string,
  enabled: boolean,
  includeHealth = false,
  healthWindow?: { from?: string; to?: string },
) {
  const params = new URLSearchParams()
  if (includeHealth) {
    params.set('include_health', 'true')
    if (healthWindow?.from) params.set('health_from', healthWindow.from)
    if (healthWindow?.to) params.set('health_to', healthWindow.to)
  }
  const query = params.toString()
  return useQuery({
    queryKey: [
      'path-entities',
      tenantID,
      testId,
      includeHealth,
      healthWindow?.from,
      healthWindow?.to,
    ],
    enabled: !!testId && enabled,
    queryFn: () =>
      apiFetch<EntityPathResult>(
        `/tests/${encodeURIComponent(testId ?? '')}/path/entities${query ? `?${query}` : ''}`,
      ),
  })
}

function normalizePath(path: Path): Path {
  return {
    ...path,
    hops: (path.hops ?? []).map((hop) => ({ ...hop, nodes: hop.nodes ?? [] })),
    links: path.links ?? [],
  }
}

/** One place a test's path can be read from: the control plane or an agent. */
export interface PathVantage {
  vantage: string
  label: string
  agent_id?: string
  agent_name?: string
  /** An agent test's vantage: forward from a source agent toward the target
   * agent, reverse from the target agent back toward its source. */
  direction?: 'forward' | 'reverse'
  /** An agent test's vantage: the agent it traces toward. */
  peer_agent_id?: string
  peer_agent_name?: string
  /** Whether a path was traced from here yet; absent when it was not checked. */
  has_path?: boolean
  /** When the newest path from here was traced. */
  latest_at?: string
}

export const controlPlaneVantage = 'control_plane'

function vantageQuery(vantage: string | undefined): string {
  return vantage && vantage !== controlPlaneVantage ? `vantage=${encodeURIComponent(vantage)}` : ''
}

/** Where a test's path can be read from (blind test G1). */
export function usePathVantages(testId: string | undefined) {
  return useQuery({
    queryKey: ['path-vantages', testId],
    enabled: !!testId,
    queryFn: () =>
      apiFetch<{ items: PathVantage[] }>(
        `/tests/${encodeURIComponent(testId ?? '')}/path/vantages`,
      ).then((r) => r.items ?? []),
  })
}

/** usePath fetches the latest discovered path for a test; null when none
 * exists. known is that vantage's has_path: when the server already said there
 * is none, this does not ask again. Pass 'loading' to wait for that answer. */
export function usePath(testId: string | undefined, vantage?: string, known?: boolean | 'loading') {
  return useQuery({
    queryKey: ['path', testId, vantage ?? controlPlaneVantage, known === false ? 'none' : 'stored'],
    enabled: !!testId && known !== 'loading',
    queryFn: async (): Promise<Path | null> => {
      if (known === false) return null
      const query = vantageQuery(vantage)
      try {
        return normalizePath(
          await apiFetch<Path>(
            `/tests/${encodeURIComponent(testId ?? '')}/path${query ? `?${query}` : ''}`,
          ),
        )
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) return null
        throw e
      }
    },
  })
}

/** Bounded immutable rounds for the selected tenant-owned test. Opaque IDs are
 * selectors only; the server still scopes them by session tenant and target. */
export function usePathHistory(
  testId: string | undefined,
  options: PathHistoryOptions = {},
  enabled = true,
) {
  const roundIds = (options.roundIds ?? []).filter(Boolean).slice(0, 2)
  return useQuery({
    queryKey: [
      'path-history',
      testId,
      options.from,
      options.to,
      roundIds,
      options.vantage ?? controlPlaneVantage,
    ],
    enabled: !!testId && enabled,
    queryFn: () => fetchPathHistory(testId ?? '', { ...options, roundIds }),
  })
}

/** The rounds of a test's path between two times, the newest first. */
export async function fetchPathHistory(
  testId: string,
  options: PathHistoryOptions,
  limit = 50,
): Promise<PathSnapshot[]> {
  const params = new URLSearchParams({ limit: String(limit) })
  if (options.from) params.set('from', options.from)
  if (options.to) params.set('to', options.to)
  for (const id of options.roundIds ?? []) params.append('round_id', id)
  if (options.vantage && options.vantage !== controlPlaneVantage)
    params.set('vantage', options.vantage)
  const { items } = await apiFetch<{ items: PathSnapshot[] }>(
    `/tests/${encodeURIComponent(testId)}/path/history?${params.toString()}`,
  )
  return (items ?? []).map((snapshot) => ({ ...snapshot, path: normalizePath(snapshot.path) }))
}

/** One vantage's newest round in a path overlay. */
export interface PathOverlayItem extends Omit<PathVantage, 'has_path' | 'latest_at'> {
  round_id: string
  observed_at: string
  path: Path
}

/** Every vantage's newest round for one test (at or before `at`, when set). */
export interface PathOverlay {
  test_id: string
  target: string
  truncated: boolean
  items: PathOverlayItem[]
}

/** usePathOverlay reads every vantage's path for a test at once, so the path
 * view can draw the control plane and each agent on one graph. */
export function usePathOverlay(testId: string | undefined, at?: string) {
  return useQuery({
    queryKey: ['path-overlay', testId, at ?? 'latest'],
    enabled: !!testId,
    queryFn: async (): Promise<PathOverlay> => {
      const query = at ? `at=${encodeURIComponent(at)}` : ''
      const overlay = await apiFetch<PathOverlay>(
        `/tests/${encodeURIComponent(testId ?? '')}/path/overlay${query ? `?${query}` : ''}`,
      )
      return {
        ...overlay,
        items: (overlay.items ?? []).map((item) => ({ ...item, path: normalizePath(item.path) })),
      }
    },
  })
}

/** useDiscoverPath triggers a fresh discovery for a test. */
export function useDiscoverPath(testId: string | undefined) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () =>
      apiFetch<Path>(`/tests/${encodeURIComponent(testId ?? '')}/path`, { method: 'POST' }).then(
        normalizePath,
      ),
    onSuccess: (p) => {
      qc.setQueryData(['path', testId, controlPlaneVantage, 'stored'], p)
      qc.setQueryData<PathVantage[]>(['path-vantages', testId], (known) =>
        known?.map((v) => (v.vantage === controlPlaneVantage ? { ...v, has_path: true } : v)),
      )
      void qc.invalidateQueries({ queryKey: ['path-vantages', testId] })
      void qc.invalidateQueries({ queryKey: ['path-history', testId] })
      void qc.invalidateQueries({ queryKey: ['path-overlay', testId] })
      void qc.invalidateQueries({ queryKey: ['path-entities'] })
    },
  })
}
