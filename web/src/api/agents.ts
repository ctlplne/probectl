// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect } from 'react'
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '../auth/useAuth'
import { apiFetch } from './client'

export interface Agent {
  id: string
  name: string
  hostname: string
  /** The address other agents probe to reach this one in agent tests. */
  advertise_address?: string
  agent_version: string
  status: 'registered' | 'online' | 'offline'
  capabilities: string[]
  labels?: Record<string, string>
  last_seen_at?: string
  heartbeat_age_seconds?: number
  heartbeat_state?: 'ready' | 'stale' | 'never_seen'
  heartbeat_reason?: string
  version_state?: 'current' | 'supported_skew' | 'unsupported' | 'unknown'
  version_reason?: string
  // DPR-176: the credential the agent runs on, not its liveness. An agent keeps
  // working on the identity it holds and then stops for good, so a failing
  // rotation is invisible in the heartbeat until it is already too late.
  identity_expires_at?: string
  identity_state?: 'current' | 'renewal_overdue' | 'expired' | 'unknown'
  identity_reason?: string
  readiness_state?:
    | 'ready'
    | 'stale'
    | 'never_connected'
    | 'unsupported_capability'
    | 'version_skew'
    | 'identity_expired'
    | 'identity_renewal_overdue'
  readiness_reason?: string
  rollout_id?: string
  rollout_target?: string
  rollout_cohort?: 'canary' | 'early' | 'main'
  rollout_state?: 'pending' | 'applying' | 'complete' | 'halted'
  rollout_halted?: boolean
  rollout_halt_reason?: string
  last_failure?: string
  // G9: whether the agent runs its tenant's current central test set. Absent
  // when central test distribution is off and for bus collectors.
  test_set?: {
    applied_version: number
    current_version: number
    in_sync: boolean
  }
  // D-43: the L7 capture posture an eBPF agent last reported over its mTLS
  // channel. Absent for agents that never reported one.
  l7_capture_posture?: AgentL7CapturePosture
  next_safe_action?: {
    kind:
      | 'inspect_heartbeat'
      | 'inspect_collector_input'
      | 'review_capabilities'
      | 'review_staged_rollout'
      | 'verify_rollout_wave'
      | 'review_halted_rollout'
      | 'inspect_evidence'
      | 'reenroll_identity'
      | 'inspect_identity'
    label: string
    reason: string
    href: string
  }
}

export interface AgentL7CapturePosture {
  enabled: boolean
  consent_tenant?: string
  consent_mismatch?: boolean
  scope: string[]
  redaction_mode: 'length' | 'metadata' | 'headers' | 'full'
  effective_mode?: '' | 'length' | 'metadata' | 'headers' | 'full'
  redaction_floor?: '' | 'length' | 'metadata' | 'headers' | 'full'
  active: boolean
  state: 'off' | 'refused_consent' | 'refused_floor' | 'attach_failed' | 'capturing' | 'replaying'
  reported_at: string
}

export interface AgentsPage {
  items: Agent[]
  next_cursor?: string
  control_version?: string
  agent_transport_running?: boolean
  agent_port?: number
  rollouts_available?: boolean
}

export interface MintAgentEnrollTokenInput {
  agent_id?: string
  name?: string
  ttl_seconds?: number
}

export interface AgentEnrollToken {
  token: string
  id: string
  tenant_id: string
  expires_at: string
  server_cert_pin?: string
}

export type CollectorPlane = 'bgp' | 'flow' | 'device' | 'ebpf' | 'endpoint'
export type DeviceCollectionProfile = 'minimal' | 'standard' | 'topology-rich'

export interface RegisterCollectorInput {
  token: string
  plane: CollectorPlane
  hostname?: string
  collection_profile?: DeviceCollectionProfile
}

export interface CollectorRegistration {
  tenant_id: string
  agent_id: string
  plane: CollectorPlane
  hostname?: string
  capabilities: string[]
  config: {
    env: Record<string, string>
    /** A string, or a nested mapping for a nested collector key (bus: {namespace}). */
    yaml: Record<string, unknown>
    startup_command?: string
  }
}

export interface OnboardingProgress {
  agent_enroll_token_created: boolean
  agent_registered: boolean
  agent_connected: boolean
  producer_healthy: boolean
  first_test_created: boolean
  first_result_received: boolean
  first_finding_visible: boolean
  scim_token_created: boolean
  readiness_steps_complete: number
  readiness_steps_total: number
  first_finding?: {
    title: string
    type: string
    target: string
    success: boolean
    observed_at: string
    href: string
  }
  producers: OnboardingReadiness[]
  engines: OnboardingReadiness[]
  /**
   * The deployment-wide PROBECTL_DEPLOYMENT_PROFILE (D-57). Omitted when the
   * server does not know it; onboarding then treats the install as hosted.
   */
  deployment_profile?: DeploymentProfile
}

export type DeploymentProfile = 'single' | 'multi-tenant' | 'regulated'

export interface OnboardingReadiness {
  id: string
  state: 'ready' | 'quiet' | 'blocked'
  detail: string
  next_action: string
}

// UX-004: the agent fleet can be large, so the list MUST ride the backend's
// cursor pagination (handleListAgents: ?after=<id>&limit=<n>, next_cursor when a
// full page is returned). Previously useAgents() fetched bare `/agents` and
// rendered every row — unbounded at fleet scale. Now it pages with
// useInfiniteQuery; the page wires a load-more control and the Table bounds the
// rows it actually renders.
export const AGENTS_PAGE_SIZE = 100

export function useAgents(enabled = true, refetchInterval: number | false = false) {
  const { tenant } = useAuth()
  return useInfiniteQuery({
    queryKey: ['agents', tenant.id],
    enabled,
    refetchInterval,
    initialPageParam: '',
    queryFn: ({ pageParam, signal }) => {
      const params = new URLSearchParams({ limit: String(AGENTS_PAGE_SIZE) })
      if (pageParam) params.set('after', pageParam)
      return apiFetch<AgentsPage>(`/agents?${params.toString()}`, {
        signal,
        headers: { 'X-Probectl-Tenant': tenant.id },
      })
    },
    // next_cursor is present only when the page was full; absent = end of set.
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  })
}

const MOST_AGENT_PAGES = 50

/** Every agent, page after page: a count of the first page would be a wrong one. */
export function useAllAgents(enabled = true, refetchInterval: number | false = false) {
  // api-error-covered: agents — returned whole; every caller renders agents.isError
  const agents = useAgents(enabled, refetchInterval)
  const { hasNextPage, isFetchingNextPage, fetchNextPage } = agents
  const pages = agents.data?.pages.length ?? 0
  useEffect(() => {
    if (hasNextPage && !isFetchingNextPage && pages < MOST_AGENT_PAGES) void fetchNextPage()
  }, [hasNextPage, isFetchingNextPage, fetchNextPage, pages])
  return agents
}

const NAME_PAGE_SIZE = 1000
const NAME_PAGES = 10
const noNames: ReadonlyMap<string, string> = new Map()

/** Until the names are in, so that no ID stands where a name will be a moment later. */
class NamesToCome extends Map<string, string> {
  override get(): string {
    return '…'
  }
}
const namesToCome: ReadonlyMap<string, string> = new NamesToCome()

/**
 * What each agent is called, by ID. Telemetry names its agent by ID alone, which
 * tells nobody whose laptop or which site it came from. Without the right to read
 * the fleet, or past its first 10,000 agents, a screen falls back to the ID.
 */
export function useAgentNames(): ReadonlyMap<string, string> {
  const { tenant } = useAuth()
  const names = useQuery({
    queryKey: ['agents', tenant.id, 'names'],
    staleTime: 60_000,
    retry: false,
    queryFn: async ({ signal }) => {
      const found = new Map<string, string>()
      let after = ''
      for (let page = 0; page < NAME_PAGES; page += 1) {
        const params = new URLSearchParams({ limit: String(NAME_PAGE_SIZE) })
        if (after) params.set('after', after)
        const batch = await apiFetch<AgentsPage>(`/agents?${params.toString()}`, {
          signal,
          headers: { 'X-Probectl-Tenant': tenant.id },
        })
        for (const agent of batch.items) found.set(agent.id, agent.name || agent.hostname)
        if (!batch.next_cursor) break
        after = batch.next_cursor
      }
      return found
    },
  })
  return names.data ?? (names.isPending ? namesToCome : noNames)
}

/** What an agent has to know of the control plane: its version, that it listens, and on which port. */
export function useAgentGateway(): { version?: string; listening: boolean; port?: number } {
  const { tenant } = useAuth()
  const page = useQuery({
    queryKey: ['agents', tenant.id, 'gateway'],
    staleTime: Infinity,
    retry: false,
    queryFn: ({ signal }) =>
      apiFetch<AgentsPage>(`/agents?limit=1`, {
        signal,
        headers: { 'X-Probectl-Tenant': tenant.id },
      }),
  })
  // Only a clear no counts as one: without an answer there is nothing to warn of.
  const answer = page.isError ? undefined : page.data
  return {
    version: answer?.control_version,
    listening: answer?.agent_transport_running !== false,
    port: answer?.agent_port,
  }
}

/** The agent that a handed-out key was made for, as soon as it has joined. */
export function useAgentArrival(id: string | undefined) {
  const { tenant } = useAuth()
  return useQuery<Agent | null>({
    queryKey: ['agents', tenant.id, 'arrival', id],
    enabled: Boolean(id),
    retry: false,
    refetchInterval: (query) => (query.state.data?.status === 'online' ? false : 3_000),
    queryFn: async ({ signal }) => {
      const page = await apiFetch<AgentsPage>(`/agents?id=${encodeURIComponent(id ?? '')}`, {
        signal,
        headers: { 'X-Probectl-Tenant': tenant.id },
      })
      return page.items[0] ?? null
    },
  })
}

export function useMintAgentEnrollToken() {
  const client = useQueryClient()
  return useMutation({
    onSuccess: () => void client.invalidateQueries({ queryKey: ['onboarding', 'progress'] }),
    mutationFn: (input: MintAgentEnrollTokenInput) =>
      apiFetch<AgentEnrollToken>('/agents/enroll-tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
  })
}

export function useRegisterCollector() {
  return useMutation({
    mutationFn: (input: RegisterCollectorInput) =>
      apiFetch<CollectorRegistration>('/collectors/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
  })
}

export function useOnboardingProgress({ enabled }: { enabled: boolean }) {
  return useQuery({
    queryKey: ['onboarding', 'progress'],
    queryFn: () => apiFetch<OnboardingProgress>('/onboarding/progress'),
    enabled,
    refetchInterval: 5_000,
  })
}

/** Flatten the paged result into the agent rows fetched so far. */
export function flattenAgents(pages: AgentsPage[] | undefined): Agent[] {
  return (pages ?? []).flatMap((p) => p.items)
}

/** Fleet metadata is repeated per cursor page; the first page is authoritative. */
export function fleetMetadata(pages: AgentsPage[] | undefined) {
  const first = pages?.[0]
  return {
    controlVersion: first?.control_version ?? '',
    rolloutsAvailable: first?.rollouts_available === true,
  }
}
