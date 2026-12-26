// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import { useAuth } from '../auth/useAuth'
import type { Incident, Severity } from './incidents'
import type {
  AlertDDoSEvaluationEvidence,
  AlertFieldEvaluationEvidence,
  AlertSeasonalEvaluation,
  AlertSeasonalSourceInput,
  AlertSeasonalSourceState,
  AlertTagFilterState as GeneratedAlertTagFilterState,
} from './sdk.gen'
import type { FlowQueryFilterGroup } from './flowExplorer'

export type { AlertQueryCondition, AlertQuerySourceInput, AlertQuerySourceState } from './sdk.gen'
import type { AlertQuerySourceInput, AlertQuerySourceState } from './sdk.gen'

export type { AlertPathHealthSourceInput, AlertPathHealthSourceState } from './sdk.gen'
import type { AlertPathHealthSourceInput, AlertPathHealthSourceState } from './sdk.gen'

export type {
  AlertSeasonalCadence,
  AlertSeasonalDirection,
  AlertSeasonalFlowInput,
} from './sdk.gen'
export const seasonalFlowAlertMetric = 'probectl_flow_seasonal_measure'

export function createSeasonalFlowAlert(
  tenantID: string,
  name: string,
  seasonal_source: AlertSeasonalSourceInput,
  signal: AbortSignal,
) {
  return apiFetch<AlertRule>('/alerts', {
    method: 'POST',
    signal,
    headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
    body: JSON.stringify({ name, seasonal_source }),
  })
}

export const pathHealthAlertMetric = 'probectl_device_path_error_climb'

export function seasonalAlertSource(
  tenantID: string,
  ruleID: string,
  method: 'GET' | 'PUT' | 'DELETE',
  signal: AbortSignal,
  source?: AlertSeasonalSourceInput,
) {
  return apiFetch<AlertSeasonalSourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/seasonal-source`,
    {
      method,
      signal,
      headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
      body: method === 'PUT' ? JSON.stringify(source) : undefined,
    },
  )
}

export function getAlertPathHealthSource(tenantID: string, ruleID: string, signal: AbortSignal) {
  return apiFetch<AlertPathHealthSourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/path-health-source`,
    {
      signal,
      headers: { 'X-Probectl-Tenant': tenantID },
    },
  )
}

export function putAlertPathHealthSource(
  tenantID: string,
  ruleID: string,
  input: AlertPathHealthSourceInput,
  signal: AbortSignal,
) {
  return apiFetch<AlertPathHealthSourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/path-health-source`,
    {
      method: 'PUT',
      signal,
      headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
      body: JSON.stringify(input),
    },
  )
}

export function clearAlertPathHealthSource(tenantID: string, ruleID: string, signal: AbortSignal) {
  return apiFetch<AlertPathHealthSourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/path-health-source`,
    {
      method: 'DELETE',
      signal,
      headers: { 'X-Probectl-Tenant': tenantID },
    },
  )
}

export function createPathHealthAlert(
  tenantID: string,
  name: string,
  path_health_source: AlertPathHealthSourceInput,
  signal: AbortSignal,
) {
  return apiFetch<AlertRule>('/alerts', {
    method: 'POST',
    signal,
    headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
    body: JSON.stringify({ name, path_health_source }),
  })
}

export type { AlertQueryGroupInspection } from './sdk.gen'
import type { AlertQueryGroupInspection } from './sdk.gen'

export function getAlertQueryGroup(
  tenantID: string,
  ruleID: string,
  group: string,
  signal: AbortSignal,
) {
  return apiFetch<AlertQueryGroupInspection>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/query-group?group=${encodeURIComponent(group)}`,
    {
      signal,
      headers: { 'X-Probectl-Tenant': tenantID },
    },
  )
}

export function getAlertFieldReceipt(
  tenantID: string,
  ruleID: string,
  fingerprint: string,
  signal: AbortSignal,
) {
  return apiFetch<AlertFieldEvaluationEvidence>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/field-receipt?fingerprint=${encodeURIComponent(fingerprint)}`,
    { signal, headers: { 'X-Probectl-Tenant': tenantID } },
  )
}

export function getAlertDDoSReceipt(
  tenantID: string,
  ruleID: string,
  fingerprint: string,
  signal: AbortSignal,
) {
  return apiFetch<AlertDDoSEvaluationEvidence>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/ddos-receipt?fingerprint=${encodeURIComponent(fingerprint)}`,
    { signal, headers: { 'X-Probectl-Tenant': tenantID } },
  )
}

export const savedQueryAlertMetric = 'probectl_explorer_query_condition'

export function getAlertQuerySource(tenantID: string, ruleID: string, signal: AbortSignal) {
  return apiFetch<AlertQuerySourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/query-source`,
    {
      signal,
      headers: { 'X-Probectl-Tenant': tenantID },
    },
  )
}

/** What a rule about traffic waits for, for someone who may read its query. */
export function useAlertQuerySource(tenantID: string, ruleID: string | null, enabled: boolean) {
  return useQuery({
    queryKey: ['alerts', 'query-source', tenantID, ruleID],
    queryFn: ({ signal }) => getAlertQuerySource(tenantID, ruleID!, signal),
    enabled: enabled && Boolean(ruleID),
    retry: false,
  })
}

export function putAlertQuerySource(
  tenantID: string,
  ruleID: string,
  input: AlertQuerySourceInput,
  signal: AbortSignal,
) {
  return apiFetch<AlertQuerySourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/query-source`,
    {
      method: 'PUT',
      signal,
      headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
      body: JSON.stringify(input),
    },
  )
}

export function clearAlertQuerySource(tenantID: string, ruleID: string, signal: AbortSignal) {
  return apiFetch<AlertQuerySourceState>(
    `/alerts/rules/${encodeURIComponent(ruleID)}/query-source`,
    {
      method: 'DELETE',
      signal,
      headers: { 'X-Probectl-Tenant': tenantID },
    },
  )
}

export function createSavedQueryAlert(
  tenantID: string,
  name: string,
  query_source: AlertQuerySourceInput,
  signal: AbortSignal,
) {
  return apiFetch<AlertRule>('/alerts', {
    method: 'POST',
    signal,
    headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
    body: JSON.stringify({ name, query_source }),
  })
}

// The shared editor retains the complete nested grammar; generated SDK groups
// currently project nested anonymous objects as JsonObject rather than this
// recursive view type. No data is trimmed or coerced at this boundary.
export type AlertTagFilterState = Omit<GeneratedAlertTagFilterState, 'tag_filter'> & {
  tag_filter?: Omit<NonNullable<GeneratedAlertTagFilterState['tag_filter']>, 'filter'> & {
    filter: FlowQueryFilterGroup
  }
}

export function getAlertTagFilter(tenantID: string, ruleID: string, signal: AbortSignal) {
  return apiFetch<AlertTagFilterState>(`/alerts/rules/${encodeURIComponent(ruleID)}/tag-filter`, {
    signal,
    headers: { 'X-Probectl-Tenant': tenantID },
  })
}

export function putAlertTagFilter(
  tenantID: string,
  ruleID: string,
  filter: FlowQueryFilterGroup,
  signal: AbortSignal,
) {
  return apiFetch<AlertTagFilterState>(`/alerts/rules/${encodeURIComponent(ruleID)}/tag-filter`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'X-Probectl-Tenant': tenantID },
    body: JSON.stringify({ target_kind: 'test', filter }),
    signal,
  })
}

export function clearAlertTagFilter(tenantID: string, ruleID: string, signal: AbortSignal) {
  return apiFetch<undefined>(`/alerts/rules/${encodeURIComponent(ruleID)}/tag-filter`, {
    method: 'DELETE',
    headers: { 'X-Probectl-Tenant': tenantID },
    signal,
  })
}

/**
 * The S16 alerting API (surface: S-FE1). Two halves:
 *  - Alert RULES (durable config, /v1/alerts CRUD).
 *  - ACTIVE alerts (engine truth, /v1/alerts/active + silence/ack actions).
 * The UI never derives alert state client-side: every action returns the
 * engine's updated view and the list re-polls the engine.
 */

/** Where a rule sends: one of the tenant's notification channels by id, or an address of its own. */
export type ChannelType =
  'webhook' | 'email' | 'slack' | 'teams' | 'pagerduty' | 'opsgenie' | 'saved'

export interface ChannelSpec {
  type: ChannelType
  channel_id?: string
  url?: string
  secret?: string
  recipients?: string[]
}

export interface OncallOutboundConnector {
  id: string
  provider: string
  tenant_routed: boolean
  endpoint_configured: boolean
  endpoint_tls_configured: boolean
  endpoint_host?: string
  credential_configured: boolean
  endpoint_secrets_redacted: boolean
}

export interface OncallInboundWebhook {
  id: string
  provider: string
  path: string
  credential_configured: boolean
}

export interface OncallProviderStatus {
  provider: string
  outbound_connector_count: number
  inbound_webhook_count: number
}

export interface OncallStatus {
  id: string
  name: string
  summary: string
  configured: boolean
  dispatcher_running: boolean
  outbound_configured: boolean
  inbound_configured: boolean
  outbound_connector_count: number
  inbound_webhook_count: number
  tls_required: boolean
  secrets_redacted: boolean
  providers: OncallProviderStatus[]
  outbound: OncallOutboundConnector[]
  inbound: OncallInboundWebhook[]
  supported_providers: string[]
}

/** D-61: what a trap rule matches in the tenant's stored SNMP traps. */
export interface AlertTrapMatch {
  trap_oid: string
  clear_trap_oid?: string
  device?: string
  varbind_oid?: string
  varbind_value?: string
  hold_seconds?: number
}

export interface AlertRule {
  id: string
  tenant_id: string
  name: string
  enabled: boolean
  has_tag_filter?: boolean
  has_dependency_policy?: boolean
  has_seasonal_source?: boolean
  metric: string
  match?: Record<string, string>
  type: 'threshold' | 'baseline' | 'trap'
  comparison?: 'gt' | 'lt' | 'gte' | 'lte'
  trap?: AlertTrapMatch | null
  threshold?: number
  window?: number
  sensitivity?: number
  for_n?: number
  renotify_seconds?: number
  severity: Severity
  channels?: ChannelSpec[]
  created_at: string
  updated_at: string
}

/** The create/update body (server validates; id/timestamps are server-owned). */
export type AlertRuleInput = Omit<
  AlertRule,
  | 'id'
  | 'tenant_id'
  | 'created_at'
  | 'updated_at'
  | 'has_tag_filter'
  | 'has_dependency_policy'
  | 'has_seasonal_source'
  | 'comparison'
> & { comparison?: AlertRule['comparison'] | '' }

export interface ActiveAlert {
  /** The open incident that holds it, for somebody who may read incidents. */
  incident_id?: string
  /** The test or the agent by name. */
  subject?: string
  measured_by?: string
  /** What was measured, with its unit and the limit of the rule. */
  sentence?: string
  /** What to look at first, when the failure is a known one. Advice, not a finding. */
  first_check?: string
  fingerprint: string
  evaluation_fingerprint: string
  rule_id: string
  rule_name: string
  severity: Severity
  metric: string
  labels?: Record<string, string>
  value: number
  value_withheld?: boolean
  reason: string
  since: string
  last_seen_at: string
  silenced_until?: string
  acked_by?: string
  acked_at?: string
}

export type AlertEvaluationState =
  'no_data' | 'warming' | 'normal' | 'pending' | 'firing' | 'steady' | 'resolved'

export interface AlertEvaluationExpectation {
  kind: 'threshold' | 'baseline'
  comparison?: 'gt' | 'lt' | 'gte' | 'lte' | 'eq' | 'neq'
  threshold?: number
  mean?: number
  stddev?: number
  lower?: number
  upper?: number
  seasonal?: AlertSeasonalEvaluation
}

export interface AlertEvaluationReceipt {
  tag_selection?: { target_kind: 'test'; tag_revision: string; as_of: string }
  contract_version: 'probectl.alert-evaluation/v1'
  fingerprint: string
  rule_id: string
  rule_revision: string
  state: AlertEvaluationState
  observed_at: string
  observed_value?: number
  expectation: AlertEvaluationExpectation
  breach_count: number
  required_breaches: number
  warmup_samples?: number
  warmup_required?: number
  reason: string
  labels?: Record<string, string>
}

export interface AlertEvaluationsResponse {
  contract_version: 'probectl.alert-evaluations/v1'
  tag_selection_access?: 'available' | 'withheld'
  items: AlertEvaluationReceipt[]
  truncated: boolean
  limit: number
  freshness: 'current' | 'stale' | 'unavailable'
  latest_at?: string
  evaluator_running: boolean
  persistence_running: boolean
  retention: {
    max_per_series: number
    max_per_rule: number
    expires_days: number
  }
}

export interface AlertWorkflowOperation {
  action: 'acknowledged' | 'silenced' | 'unsilenced'
  actor: string
  reason: string
  started_at: string
  expires_at?: string
  delivery_status: string
  audit_ref: string
}

export interface AlertWorkflowDelivery {
  connector: string
  external_ref: string
  status: string
  created_at: string
  updated_at: string
  receipt_ref: string
}

export interface AlertWorkflow {
  alert?: ActiveAlert
  operations: AlertWorkflowOperation[]
  incident?: Incident
  deliveries: AlertWorkflowDelivery[]
  evaluator_running: boolean
  persistence_running: boolean
  connector_running: boolean
  dependency?: AlertDependencyWorkflow
}

export interface AlertDependencyWorkflow {
  state: 'held' | 'pending' | 'ordinary' | 'recheck_required' | 'withheld'
  reason: string
  context_id?: string
  entity_id?: string
  evidence_id?: string
  observation_id?: string
  as_of?: string
  fresh_until?: string
  causes?: Array<{
    entity_id: string
    incident_id: string
    observed_at: string
    fresh_until: string
  }>
}

export interface AlertActionResponse extends ActiveAlert {
  persistence_running: boolean
  operation_actor: string
  operation_reason: string
  operation_started_at: string
  audit_ref?: string
}

export type MaintenanceRecurrence = '' | 'daily' | 'weekly'

export interface MaintenanceWindow {
  id: string
  tenant_id?: string
  name: string
  reason?: string
  starts_at: string
  ends_at: string
  recurrence?: MaintenanceRecurrence
  match?: Record<string, string>
  rule_ids?: string[]
  created_by?: string
  audit_ref?: string
  created_at?: string
  updated_at?: string
}

export type MaintenanceWindowInput = Omit<
  MaintenanceWindow,
  'id' | 'tenant_id' | 'created_by' | 'created_at' | 'updated_at'
> & { id?: string }

interface ActiveAlertsResponse {
  items: ActiveAlert[]
  evaluator_running: boolean
}

interface MaintenanceWindowsResponse {
  items: MaintenanceWindow[]
  evaluator_running: boolean
}

/** useActiveAlerts polls the engine's firing set (engine truth, 15s cadence). */
export function useActiveAlerts(enabled = true) {
  return useQuery({
    queryKey: ['alerts', 'active'],
    enabled,
    queryFn: () => apiFetch<ActiveAlertsResponse>('/alerts/active'),
    refetchInterval: 15_000,
  })
}

/** useAlertEvaluations reads the bounded server-authored state-transition ledger. */
export function useAlertEvaluations(ruleID: string | undefined, fingerprint?: string) {
  const { tenant, user, permissions } = useAuth()
  const scope = JSON.stringify([tenant.id, user.id, permissions.slice().sort()])
  const query = new URLSearchParams()
  if (fingerprint) query.set('fingerprint', fingerprint)
  const suffix = query.size > 0 ? `?${query.toString()}` : ''
  return useQuery({
    queryKey: ['alerts', 'evaluations', scope, ruleID, fingerprint ?? ''],
    enabled: !!ruleID,
    queryFn: ({ signal }) =>
      apiFetch<AlertEvaluationsResponse>(
        `/alerts/${encodeURIComponent(ruleID ?? '')}/evaluations${suffix}`,
        { signal },
      ),
    retry: false,
  })
}

export function useAlertWorkflow(fingerprint: string | undefined, incidentID?: string) {
  const query = new URLSearchParams()
  if (incidentID) query.set('incident_id', incidentID)
  const suffix = query.size > 0 ? `?${query.toString()}` : ''
  return useQuery({
    queryKey: ['alerts', 'workflow', fingerprint, incidentID ?? ''],
    enabled: !!fingerprint,
    queryFn: () =>
      apiFetch<AlertWorkflow>(
        `/alerts/active/${encodeURIComponent(fingerprint ?? '')}/workflow${suffix}`,
      ),
    retry: false,
  })
}

export function useMaintenanceWindows() {
  return useQuery({
    queryKey: ['alerts', 'maintenance'],
    queryFn: () => apiFetch<MaintenanceWindowsResponse>('/alerts/maintenance'),
  })
}

/** useAlertRules lists the tenant's alert rules. */
export function useAlertRules(enabled = true) {
  return useQuery({
    queryKey: ['alerts', 'rules'],
    enabled,
    queryFn: () => apiFetch<{ items: AlertRule[] }>('/alerts').then((r) => r.items),
  })
}

export function useOncallStatus() {
  return useQuery({
    queryKey: ['oncall', 'status'],
    queryFn: () => apiFetch<OncallStatus>('/oncall/status'),
  })
}

function jsonInit(method: string, body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

/** useSaveAlertRule creates (no id) or updates (id) a rule. */
export function useSaveAlertRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, input }: { id?: string; input: AlertRuleInput }) =>
      id
        ? apiFetch<AlertRule>(`/alerts/${id}`, jsonInit('PUT', input))
        : apiFetch<AlertRule>('/alerts', jsonInit('POST', input)),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['alerts', 'rules'] }),
  })
}

/** useDeleteAlertRule deletes a rule. */
export function useDeleteAlertRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => apiFetch<undefined>(`/alerts/${id}`, { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['alerts', 'rules'] }),
  })
}

export function useSaveMaintenanceWindow() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (input: MaintenanceWindowInput) =>
      apiFetch<MaintenanceWindow>('/alerts/maintenance', jsonInit('POST', input)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['alerts', 'maintenance'] })
      void qc.invalidateQueries({ queryKey: ['alerts', 'active'] })
    },
  })
}

export function useDeleteMaintenanceWindow() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      // WEB-01: encode the id so a stored '../'-bearing window id cannot turn
      // this Delete into a cross-route, same-origin DELETE (confused deputy).
      apiFetch<undefined>(`/alerts/maintenance/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['alerts', 'maintenance'] })
      void qc.invalidateQueries({ queryKey: ['alerts', 'active'] })
    },
  })
}

export function useTestOncallConnector() {
  return useMutation({
    mutationFn: (connectorID: string) =>
      apiFetch<{ accepted: boolean; connector_id: string; provider: string; status?: string }>(
        '/oncall/test',
        jsonInit('POST', { connector_id: connectorID }),
      ),
  })
}

/** useSilenceAlert silences a firing series for N minutes (0 clears). */
export function useSilenceAlert() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({
      fingerprint,
      minutes,
      reason,
    }: {
      fingerprint: string
      minutes: number
      reason?: string
    }) =>
      apiFetch<AlertActionResponse>(
        '/alerts/active/silence',
        jsonInit('POST', { fingerprint, duration_minutes: minutes, reason }),
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['alerts', 'active'] })
      void qc.invalidateQueries({ queryKey: ['alerts', 'workflow'] })
    },
  })
}

/** useAckAlert acknowledges a firing series as the caller. */
export function useAckAlert() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ fingerprint, reason }: { fingerprint: string; reason?: string }) =>
      apiFetch<AlertActionResponse>(
        '/alerts/active/ack',
        jsonInit('POST', { fingerprint, reason }),
      ),
    // Also after a refusal: the alert may be over, and then it has to go.
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['alerts', 'active'] })
      void qc.invalidateQueries({ queryKey: ['alerts', 'workflow'] })
      void qc.invalidateQueries({ queryKey: ['incidents'] }) // whoever is on an alert has its incident
    },
  })
}

/** alertStateOf derives the display state of an active alert (for filtering). */
export function alertStateOf(a: ActiveAlert): 'firing' | 'silenced' | 'acked' {
  if (a.silenced_until) return 'silenced'
  if (a.acked_by) return 'acked'
  return 'firing'
}
