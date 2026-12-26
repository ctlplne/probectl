// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch, apiFetchBytes, isApiStatus } from './client'
import type { Answer } from './ai'
import type {
  ChangeEffectsResponse,
  IncidentCarrierInput,
  IncidentDDoSReport,
  IncidentDraftRequest,
  IncidentDraftResponse,
  IncidentImpactInput,
  IncidentVerdictInput,
} from './sdk.gen'

export type Severity = 'info' | 'warning' | 'critical'
export type IncidentStatus = 'open' | 'resolved'

/** A Signal is one plane's observation on an incident timeline. plane/kind are
 *  free-form and attributes is arbitrary, so future planes need no UI changes. */
export interface Signal {
  id?: string
  plane: string
  kind: string
  severity: Severity
  title: string
  summary?: string
  target?: string
  prefix?: string
  attributes?: Record<string, string>
  occurred_at: string
}

const ddosDigest = /^[a-f0-9]{64}$/

export function incidentDDoSReceiptReference(signal?: Signal) {
  if (signal?.kind !== 'alert.ddos_assessment' || signal.plane !== 'flow') return undefined
  const rule = signal.attributes?.rule_id
  const fingerprint = signal.attributes?.['probectl.alert.ddos.receipt_fingerprint']
  const episode = signal.attributes?.['probectl.alert.ddos.episode_id']
  if (
    !rule ||
    !fingerprint ||
    !episode ||
    !ddosDigest.test(episode) ||
    !ddosDigest.test(fingerprint)
  )
    return undefined
  return { rule, fingerprint, episode }
}

export interface IncidentCorrelationOverride {
  id: string
  tenant_id: string
  source_incident_id: string
  detached_incident_id: string
  source_signal_id: string
  plane: string
  kind: string
  target?: string
  prefix?: string
  reason: string
  active: boolean
  created_by: string
  created_at: string
  reversed_by?: string
  reversal_reason?: string
  reversed_at?: string
}

export interface Incident {
  id: string
  tenant_id: string
  status: IncidentStatus
  severity: Severity
  title: string
  target?: string
  prefix?: string
  started_at: string
  last_seen_at: string
  resolved_at?: string
  /** Since when everything in an open incident is over. */
  recovered_at?: string
  /** Who is on it, and since when. Absent while nobody is. */
  taken?: { user_id: string; by: string; at: string }
  /** How it ended: by a person, because every alert is over, or because nothing new came. */
  resolution?: 'person' | 'alerts_over' | 'quiet'
  signal_count: number
  /** What the signals have in common although they are about different targets. */
  cause?: {
    kind: 'place' | 'between' | 'names' | 'network' | 'host' | 'routes'
    of?: string[]
    summary: string
  }
  signals?: Signal[]
  signals_truncated?: boolean
  signals_limit?: number
  correlation_overrides?: IncidentCorrelationOverride[]
}

export interface RoutingChangeReference {
  version: 1
  context_id: string
  router_id: string
  base_context_id: string
  base_router_id: string
  view_id: string
  generation: string
  sequence: string
  update_index: number
  batch_digest: string
  observed_at: string
  view:
    | 'adj_rib_in_pre_policy'
    | 'adj_rib_in_post_policy'
    | 'adj_rib_out_pre_policy'
    | 'adj_rib_out_post_policy'
    | 'loc_rib'
    | 'operator_loc_rib'
  action: 'announcement' | 'withdrawal' | 'selected_route_update'
  afi: 1 | 2
  safi: 1
  has_path_id: boolean
  path_id: number
  prior_present: boolean
  path_changed: boolean
  attributes_changed: boolean
}

export interface ChangeEvent {
  id: string
  source: string
  kind: string
  title: string
  summary?: string
  target?: string
  prefix?: string
  actor?: string
  ref?: string
  url?: string
  attributes?: Record<string, string>
  routing?: RoutingChangeReference
  config?: {
    current_id: string
    current_version: number
    current_hash: string
    previous_id: string
    previous_version: number
    previous_hash: string
  }
  occurred_at: string
}

export interface ChangeTimelinePage {
  items: ChangeEvent[]
  next_cursor: string
  truncated: boolean
  effective_limit: number
  change_ingest_configured: boolean
  config_archive_running: boolean
}

export function fetchChangeTimelinePage(query: URLSearchParams, signal?: AbortSignal) {
  return apiFetch<ChangeTimelinePage>(`/changes?${query.toString()}`, { signal })
}

export function fetchChangeEffects(id: string, query: URLSearchParams, signal?: AbortSignal) {
  return apiFetch<ChangeEffectsResponse>(
    `/changes/${encodeURIComponent(id)}/effects?${query.toString()}`,
    { signal },
  )
}

export interface ChangeCandidate {
  event: ChangeEvent
  score: number
  reason: string
}

export interface IncidentShareSelection {
  kind: 'evidence' | 'entity'
  id: string
}

export interface IncidentShareContext {
  from: string
  to: string
  filters: Record<string, string>
  selection?: IncidentShareSelection
}

export interface IncidentShareArtifact {
  id: string
  incident: Incident
  context: IncidentShareContext
  answer: Answer
  created_at: string
  expires_at: string
}

export interface CreateIncidentShareRequest {
  context: IncidentShareContext
}

export type IncidentJournalKind = 'note' | 'checkpoint'
export type IncidentJournalCitationState = 'available' | 'unavailable'

export interface IncidentJournalCitationRequest {
  share_id: string
  evidence_id: string
}

export interface IncidentJournalCitation extends IncidentJournalCitationRequest {
  state: IncidentJournalCitationState
  domain?: string
  plane?: string
  title?: string
  summary?: string
  occurred_at?: string
  ref?: string
}

export interface IncidentJournalEntry {
  id: string
  incident_id: string
  kind: IncidentJournalKind
  format: 'plain_text'
  body: string
  citation?: IncidentJournalCitation
  created_by: string
  /** The name of who wrote it, or their address if they have none. */
  author?: string
  created_at: string
  expires_at: string
}

export interface IncidentJournalList {
  items: IncidentJournalEntry[]
  truncated: boolean
  limit: number
}

export interface AppendIncidentJournalRequest {
  kind: IncidentJournalKind
  body: string
  citation?: IncidentJournalCitationRequest
}

/** useIncidents lists the tenant's incidents, most-recently-active first. */
export function useIncidents(enabled = true, identity?: string) {
  return useQuery({
    queryKey: identity ? ['incidents', identity] : ['incidents'],
    enabled,
    queryFn: () => apiFetch<{ items: Incident[] }>('/incidents').then((r) => r.items),
    refetchInterval: 30_000, // a new one, one that is over, or a colleague who took one
  })
}

/** The incidents in which a test raised an alarm, whatever they are called. */
export function useIncidentsOfTest(testID: string | undefined) {
  return useQuery({
    queryKey: ['incidents', 'of-test', testID],
    enabled: Boolean(testID),
    queryFn: () =>
      apiFetch<{ items: Incident[] }>(
        `/incidents?test_id=${encodeURIComponent(testID ?? '')}`,
      ).then((r) => r.items),
    refetchInterval: 60_000,
  })
}

/** Tenant-scoped change timeline used by path/incident evidence overlays. */
export function useChanges(enabled = true) {
  return useQuery({
    queryKey: ['changes'],
    enabled,
    queryFn: () => apiFetch<{ items: ChangeEvent[] }>('/changes').then((r) => r.items),
  })
}

/** useIncident fetches one incident with its bounded signal timeline. The
 * server sets signals_truncated when signal_count exceeds the returned rows. */
export function useIncident(id: string | undefined, identity?: string) {
  return useQuery({
    queryKey: identity ? ['incident', id, identity] : ['incident', id],
    enabled: !!id,
    queryFn: () => apiFetch<Incident>(`/incidents/${encodeURIComponent(id ?? '')}`),
    refetchInterval: (query) => (query.state.data?.status === 'open' ? 30_000 : false),
    // A tenant-scoped miss is authoritative. Retrying an unavailable ID only
    // delays fail-closed URL-context invalidation.
    retry: (failureCount, error) => !isApiStatus(error, 404) && failureCount < 1,
  })
}

/** Candidate changes are already tenant-scoped and ranked by the server. */
export function useIncidentChanges(id: string | undefined) {
  return useQuery({
    queryKey: ['incident-changes', id],
    enabled: !!id,
    queryFn: () =>
      apiFetch<{ items: ChangeCandidate[] }>(
        `/incidents/${encodeURIComponent(id ?? '')}/changes`,
      ).then((r) => r.items),
    retry: (failureCount, error) =>
      !isApiStatus(error, 404) && !isApiStatus(error, 503) && failureCount < 1,
  })
}

/** Creates a redacted, expiring incident snapshot. The server derives the
 * tenant from the session and performs a fresh, cited RCA before persisting. */
export function useCreateIncidentShare(id: string | undefined) {
  return useMutation({
    mutationFn: (request: CreateIncidentShareRequest) =>
      apiFetch<IncidentShareArtifact>(`/incidents/${encodeURIComponent(id ?? '')}/shares`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      }),
  })
}

/** Revocation is tenant scoped and audited by the server. */
export function useRevokeIncidentShare() {
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/incident-shares/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  })
}

/** Downloads the exact signed bytes of a probectl-evidence/v1 package. */
export function useExportIncidentEvidence(id: string | undefined) {
  return useMutation({
    gcTime: 0,
    mutationFn: (selection?: {
      impact?: IncidentImpactInput
      verdict?: IncidentVerdictInput
      carrier?: IncidentCarrierInput
      signal?: AbortSignal
    }) =>
      apiFetchBytes(`/incidents/${encodeURIComponent(id ?? '')}/exports`, {
        method: 'POST',
        headers: {
          Accept: 'application/vnd.probectl.evidence+json',
          ...(selection ? { 'Content-Type': 'application/json' } : {}),
        },
        body: selection
          ? JSON.stringify({
              impact: selection.impact,
              verdict: selection.verdict,
              carrier: selection.carrier,
            })
          : undefined,
        signal: selection?.signal,
      }),
  })
}

export function generateIncidentDraft(
  id: string,
  selection: IncidentDraftRequest,
  signal: AbortSignal,
) {
  return apiFetch<IncidentDraftResponse>(`/incidents/${encodeURIComponent(id)}/drafts`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(selection),
    signal,
  })
}

/** Reads an authenticated same-tenant share. Missing, expired, revoked, and
 * foreign-tenant IDs intentionally have the same 404 behavior. */
export function useIncidentShare(id: string | undefined) {
  return useQuery({
    queryKey: ['incident-share', id],
    enabled: !!id,
    queryFn: () =>
      apiFetch<IncidentShareArtifact>(`/incident-shares/${encodeURIComponent(id ?? '')}`),
    retry: (failureCount, error) => !isApiStatus(error, 404) && failureCount < 1,
  })
}

/** Lists one live incident journal. Cited evidence is returned only after the
 * server re-authorizes its source share in this tenant on this exact read. */
export function useIncidentJournal(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: ['incident-journal', id],
    enabled: enabled && !!id,
    queryFn: () =>
      apiFetch<IncidentJournalList>(`/incidents/${encodeURIComponent(id ?? '')}/journal`),
    retry: (failureCount, error) => !isApiStatus(error, 404) && failureCount < 1,
  })
}

/** Appends inert plain text; checkpoint citations are independently
 * re-authorized by the server before the row is written. */
export function useAppendIncidentJournal(id: string | undefined) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (request: AppendIncidentJournalRequest) =>
      apiFetch<IncidentJournalEntry>(`/incidents/${encodeURIComponent(id ?? '')}/journal`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['incident-journal', id] })
    },
  })
}

/** useChangeIncident changes the state of an incident, or who is on it. The answer has no signals: the room keeps those
 * that it shows. */
function useChangeIncident<T>(id: string | undefined, change: (vars: T) => object) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (vars: T) =>
      apiFetch<Incident>(`/incidents/${encodeURIComponent(id ?? '')}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(change(vars)),
      }),
    onSuccess: (inc) =>
      qc.setQueryData<Incident>(['incident', id], (shown) => ({
        ...inc,
        signals: inc.signals ?? shown?.signals,
        signals_truncated: inc.signals_truncated ?? shown?.signals_truncated,
        signals_limit: inc.signals_limit ?? shown?.signals_limit,
        correlation_overrides: inc.correlation_overrides ?? shown?.correlation_overrides,
      })),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['incident', id] })
      void qc.invalidateQueries({ queryKey: ['incidents'] })
      void qc.invalidateQueries({ queryKey: ['alerts'] })
    },
  })
}

/** useResolveIncident marks an incident resolved. */
export function useResolveIncident(id: string | undefined) {
  return useChangeIncident<void>(id, () => ({ status: 'resolved' }))
}

/** useReopenIncident explicitly reverses a resolved state; the server audits
 * the in-tenant incident.write principal and mirrors the PSA reopen event. */
export function useReopenIncident(id: string | undefined) {
  return useChangeIncident<void>(id, () => ({ status: 'open' }))
}

/** useTakeIncident says that the caller is on an incident and on its alerts, or gives it back. `from` is who has it on
 * this page: if a colleague was faster, the server refuses and names them. */
export function useTakeIncident(id: string | undefined) {
  return useChangeIncident<{ taken: boolean; from?: string }>(id, ({ taken, from }) => ({
    taken,
    ...(from ? { taken_from: from } : {}),
  }))
}

export function useCreateIncidentCorrelationOverride(id: string | undefined) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (request: { signal_id: string; reason: string }) =>
      apiFetch<{
        override: IncidentCorrelationOverride
        detached_incident: Incident
      }>(`/incidents/${encodeURIComponent(id ?? '')}/correlation-overrides`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['incident', id] })
      void qc.invalidateQueries({ queryKey: ['incidents'] })
    },
  })
}

export function useReverseIncidentCorrelationOverride(id: string | undefined) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (request: { override_id: string; reason: string }) =>
      apiFetch<IncidentCorrelationOverride>(
        `/incidents/${encodeURIComponent(id ?? '')}/correlation-overrides/${encodeURIComponent(request.override_id)}/reverse`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reason: request.reason }),
        },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['incident', id] })
      void qc.invalidateQueries({ queryKey: ['incidents'] })
    },
  })
}

/** severityTone maps a severity to a design-system Badge tone. */
export function severityTone(s: Severity): 'danger' | 'warning' | 'info' {
  if (s === 'critical') return 'danger'
  if (s === 'warning') return 'warning'
  return 'info'
}

export function getIncidentDDoSReport(
  tenantID: string,
  incidentID: string,
  ruleID: string,
  fingerprint: string,
  signal: AbortSignal,
) {
  return apiFetch<IncidentDDoSReport>(
    `/incidents/${encodeURIComponent(incidentID)}/ddos-report?rule_id=${encodeURIComponent(ruleID)}&fingerprint=${encodeURIComponent(fingerprint)}`,
    { signal, headers: { 'X-Probectl-Tenant': tenantID } },
  )
}
