// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useId, useMemo, useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import styles from './alerts.module.css'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Modal,
  Select,
  Table,
  useToast,
  type Column,
} from '../components'
import { severityTone } from '../api/incidents'
import {
  alertStateOf,
  useAlertEvaluations,
  useAlertWorkflow,
  useAckAlert,
  useActiveAlerts,
  useAlertRules,
  useDeleteMaintenanceWindow,
  useMaintenanceWindows,
  useDeleteAlertRule,
  useOncallStatus,
  useSaveMaintenanceWindow,
  useSaveAlertRule,
  useSilenceAlert,
  useTestOncallConnector,
  type ActiveAlert,
  type AlertActionResponse,
  type AlertEvaluationExpectation,
  type AlertEvaluationState,
  type AlertRule,
  type AlertRuleInput,
  type AlertTrapMatch,
  type AlertWorkflowOperation,
  type ChannelSpec,
  type ChannelType,
  type MaintenanceRecurrence,
  type MaintenanceWindow,
  type MaintenanceWindowInput,
  type OncallInboundWebhook,
  type OncallOutboundConnector,
} from '../api/alerts'
import { useIncidents, type Incident } from '../api/incidents'
import { useNotificationChannels } from '../api/notificationChannels'
import { RowActionsMenu, type RowAction } from '../components/RowActionsMenu'
import { DateTime } from '../time/DateTime'
import { formatDecimal } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { FilterBar, SavedViews } from './listControls'
import { filterValue, filtersForSave, setURLFilters } from './urlFilters'
import { CodeExportPanel } from './CodeExportPanel'
import { alertRuleAsCode, maintenanceWindowAsCode } from './codeExport'
import { pivotHref } from './pivotContext'
import { useAuth } from '../auth/useAuth'
import { AlertTagFilterDialog } from './AlertTagFilterDialog'
import { AlertDependencyDialog } from './AlertDependencyDialog'
import { AlertQuerySourceDialog } from './AlertQuerySourceDialog'
import { AlertPathHealthSourceDialog } from './AlertPathHealthSourceDialog'
import { AlertSeasonalSourceDialog } from './AlertSeasonalSourceDialog'
import { AlertQueryGroupPanel } from './AlertQueryGroupPanel'
import { detectedTimeZone } from '../time/zone'
import { ChannelPicker, NotificationChannelsCard } from './NotificationChannels'
import { TrafficRuleDialog } from './TrafficRuleDialog'
import { WatchChooser } from './WatchChooser'
import { WATCH_METRICS, presetFor, watchMetricLabel, type RulePreset } from './alertWatch'
import {
  savedQueryAlertMetric,
  pathHealthAlertMetric,
  seasonalFlowAlertMetric,
} from '../api/alerts'

const trapAlertMetric = 'probectl_device_trap'

function labelText(labels?: Record<string, string>): string {
  if (!labels) return ''
  return Object.entries(labels)
    .filter(([k]) => k !== 'tenant_id') // the tenant is ambient (always-visible indicator)
    .map(([k, v]) => `${k}=${v}`)
    .join(', ')
}

const CHANNEL_KINDS: Record<ChannelType, string> = {
  webhook: 'webhook',
  email: 'email',
  slack: 'Slack',
  teams: 'Microsoft Teams',
  pagerduty: 'PagerDuty',
  opsgenie: 'Opsgenie',
  saved: 'a removed channel',
}

/** A channel written into a rule itself. */
function channelLabel(c: ChannelSpec): string {
  if (c.type === 'email') return (c.recipients ?? []).join(', ')
  return CHANNEL_KINDS[c.type]
}

const COMPARED: Record<NonNullable<AlertRule['comparison']>, string> = {
  gt: 'above',
  gte: 'at least',
  lt: 'below',
  lte: 'at most',
}

const PROVIDERS: Record<string, string> = {
  halopsa: 'HaloPSA',
  pagerduty: 'PagerDuty',
  servicenow: 'ServiceNow',
  teams: 'Microsoft Teams',
}

function providerLabel(provider: string): string {
  if (PROVIDERS[provider]) return PROVIDERS[provider]
  return provider
    .split(/[-_]/)
    .map((s) => (s ? s[0].toUpperCase() + s.slice(1) : s))
    .join(' ')
}

function dateTimeInputValue(iso?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const local = new Date(d.getTime() - d.getTimezoneOffset() * 60_000)
  return local.toISOString().slice(0, 16)
}

function dateTimeInputToISO(value: string, timezone: string): string {
  if (!value) return ''
  if (timezone === 'UTC') return new Date(`${value}:00Z`).toISOString()
  return new Date(value).toISOString()
}

/** What a rule or an alert is about, in words where there are some. */
function watchedThing(metric: string): string {
  if (metric === savedQueryAlertMetric) return 'Flow traffic'
  if (metric === pathHealthAlertMetric) return 'Errors on a test’s path'
  if (metric === seasonalFlowAlertMetric) return 'Flow traffic, against its usual pattern'
  if (metric === trapAlertMetric) return 'An SNMP trap'
  return watchMetricLabel(metric) ?? metric
}

/** What it means when a metric that is only ever 1 or 0 falls to 0. */
const FALLS: Record<string, string> = {
  probectl_probe_success: 'A test run fails',
  probectl_agent_up: 'An agent is offline',
  probectl_device_reachable: 'A device does not answer its poll',
  probectl_device_if_oper_status: 'An interface is down',
}

function fallsToZero(r: AlertRule): string | undefined {
  return r.type === 'threshold' && r.comparison === 'lt' && r.threshold === 1
    ? FALLS[r.metric]
    : undefined
}

function ruleCondition(r: AlertRule): string {
  if (r.metric === savedQueryAlertMetric) return 'as its flow query says'
  if (r.metric === pathHealthAlertMetric) return 'climbing faster than the rule allows'
  if (r.type === 'trap') return trapCondition(r.trap)
  if (r.type === 'threshold') return `${COMPARED[r.comparison ?? 'gt']} ${r.threshold ?? 0}`
  if (r.has_seasonal_source) return 'outside its usual pattern for the time of day'
  if (r.metric === seasonalFlowAlertMetric) return 'choose a saved flow view to resume'
  return `more than ${r.sensitivity ?? 3} times its usual spread from normal`
}

/** What the alert's metric says now, in words where a number would say nothing. */
function alertReading(a: ActiveAlert): string {
  return a.value === 0 && FALLS[a.metric]
    ? FALLS[a.metric]
    : `${watchedThing(a.metric)}: ${formatDecimal(a.value, undefined, { maximumFractionDigits: 3 })}`
}

/** The test, device or agent an alert is about. */
function alertSubject(a: ActiveAlert): string {
  const labels = a.labels ?? {}
  const device = labels.device_name ?? labels.device
  if (device) return [device, labels.if_name].filter(Boolean).join(' ')
  return (
    labels.test_name ??
    labels.server_address ??
    labels.agent_name ??
    (a.metric === savedQueryAlertMetric ? a.rule_name : labelText(a.labels) || a.rule_name)
  )
}

/** trapCondition summarizes a trap rule's match for the rule list (D-61). */
function trapCondition(m?: AlertTrapMatch | null): string {
  if (!m) return 'trap'
  const parts = [`trap ${m.trap_oid}`]
  if (m.varbind_oid) parts.push(`${m.varbind_oid} = ${m.varbind_value ?? ''}`)
  if (m.device) parts.push(`@ ${m.device}`)
  if (m.clear_trap_oid) parts.push(`clear ${m.clear_trap_oid}`)
  parts.push(`hold ${m.hold_seconds ?? 900}s`)
  return parts.join(' · ')
}

function formatMatch(match?: Record<string, string>): string {
  if (!match) return ''
  return Object.entries(match)
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')
}

function parseMatch(value: string): Record<string, string> | undefined {
  const out: Record<string, string> = {}
  for (const raw of value.split(/[,\n]/)) {
    const item = raw.trim()
    if (!item) continue
    const i = item.indexOf('=')
    if (i <= 0) continue
    const key = item.slice(0, i).trim()
    const val = item.slice(i + 1).trim()
    if (key && val) out[key] = val
  }
  return Object.keys(out).length > 0 ? out : undefined
}

function recurrenceLabel(r?: MaintenanceRecurrence): string {
  if (r === 'daily') return 'daily'
  if (r === 'weekly') return 'weekly'
  return 'one-time'
}

function maintenanceScope(w: MaintenanceWindow, rules: AlertRule[]): string {
  const parts = []
  if (w.rule_ids && w.rule_ids.length > 0)
    parts.push(
      w.rule_ids
        .map((id) => rules.find((rule) => rule.id === id)?.name ?? 'a removed rule')
        .join(', '),
    )
  if (w.match && Object.keys(w.match).length > 0)
    parts.push(formatMatch(w.match).replace(/\n/g, ', '))
  return parts.length > 0 ? parts.join('; ') : 'every alert'
}

function activeWindowEnd(w: MaintenanceWindow, at = Date.now()): string | null {
  const start = new Date(w.starts_at).getTime()
  const end = new Date(w.ends_at).getTime()
  if (Number.isNaN(start) || Number.isNaN(end) || end <= start) return null
  const duration = end - start
  if (!w.recurrence) return at >= start && at < end ? new Date(end).toISOString() : null

  const period = w.recurrence === 'daily' ? 86_400_000 : w.recurrence === 'weekly' ? 604_800_000 : 0
  if (period <= 0 || duration >= period || at < start) return null
  const n = Math.floor((at - start) / period)
  const occurrenceStart = start + n * period
  const occurrenceEnd = occurrenceStart + duration
  return at >= occurrenceStart && at < occurrenceEnd ? new Date(occurrenceEnd).toISOString() : null
}

function maintenanceMatchesAlert(w: MaintenanceWindow, a: ActiveAlert): boolean {
  if (w.rule_ids && w.rule_ids.length > 0 && !w.rule_ids.includes(a.rule_id)) return false
  for (const [key, want] of Object.entries(w.match ?? {})) {
    if (a.labels?.[key] !== want) return false
  }
  return true
}

function activeMaintenanceForAlert(
  a: ActiveAlert,
  windows: MaintenanceWindow[],
): MaintenanceWindow[] {
  const now = Date.now()
  return windows.filter((w) => maintenanceMatchesAlert(w, a) && activeWindowEnd(w, now))
}

/** stateTone maps an active alert's display state to a Badge tone. */
function stateTone(s: 'firing' | 'silenced' | 'acked'): 'danger' | 'neutral' | 'info' {
  if (s === 'firing') return 'danger'
  if (s === 'acked') return 'info'
  return 'neutral'
}

function evaluationTone(
  state: AlertEvaluationState,
): 'danger' | 'neutral' | 'info' | 'success' | 'warning' {
  if (state === 'firing' || state === 'steady') return 'danger'
  if (state === 'pending' || state === 'warming') return 'warning'
  if (state === 'normal' || state === 'resolved') return 'success'
  if (state === 'no_data') return 'neutral'
  return 'info'
}

function evaluationExpectation(expectation: AlertEvaluationExpectation): string {
  if (expectation.kind === 'threshold') {
    return `${expectation.comparison ?? 'comparison unavailable'} ${expectation.threshold ?? 'threshold unavailable'}`
  }
  if (expectation.seasonal) {
    const calendar = expectation.seasonal.calendar
    const day = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][
      calendar.weekday
    ]
    const hour = `${String(calendar.hour).padStart(2, '0')}:00`
    const slot = seasonalBandSlot(calendar.cadence, hour, day, calendar.minute)
    const population =
      calendar.cadence === 'hourly'
        ? `${calendar.training_periods ?? 0} matching hours`
        : `${calendar.training_days.length} comparable dates`
    const phase = calendar.provisional ? ' · Provisional band' : ''
    const lower = expectation.seasonal.exact?.lower ?? expectation.lower?.toLocaleString()
    const upper = expectation.seasonal.exact?.upper ?? expectation.upper?.toLocaleString()
    if (lower !== undefined && upper !== undefined) {
      return `${slot} ${calendar.timezone} · ${lower} – ${upper} · ${population}${phase}`
    }
  }
  if (expectation.lower !== undefined && expectation.upper !== undefined) {
    return `${expectation.lower.toLocaleString()} – ${expectation.upper.toLocaleString()} (mean ${expectation.mean?.toLocaleString() ?? 'unavailable'}, σ ${expectation.stddev?.toLocaleString() ?? 'unavailable'})`
  }
  return 'Baseline band is still warming'
}

function seasonalBandSlot(
  cadence: string | undefined,
  hour: string,
  day: string,
  minute?: number | null,
) {
  if (cadence === 'hourly') {
    return minute == null ? 'Hourly band' : `Minute ${String(minute).padStart(2, '0')} each hour`
  }
  if (cadence === 'daily') return `${hour} each day`
  return `${day} ${hour}`
}

/** ActiveAlertDetail shows one firing series with its operator actions —
 *  everything rendered comes from the engine response, never client state. */
function linkedIncidentForAlert(alert: ActiveAlert, incidents: Incident[]): Incident | undefined {
  const targets = new Set(
    [alert.labels?.target, alert.labels?.server_address, alert.labels?.service]
      .map((value) => value?.trim().toLowerCase())
      .filter((value): value is string => Boolean(value)),
  )
  return incidents.find((incident) => {
    const target = (incident.target || incident.prefix || '').trim().toLowerCase()
    return (
      targets.has(target) || incident.title.toLowerCase().includes(alert.rule_name.toLowerCase())
    )
  })
}

function ActiveAlertDetail({
  alert,
  onClose,
  returnTo,
}: {
  alert: ActiveAlert
  onClose: () => void
  returnTo: string
}) {
  const { push } = useToast()
  const { permissions } = useAuth()
  const canWrite = permissions.includes('alert.write')
  const silence = useSilenceAlert()
  const ack = useAckAlert()
  // api-error-covered: silence, ack — act() converts rejected mutateAsync
  // promises into an accessible danger toast shared by all alert actions.
  const incidents = useIncidents()
  const oncall = useOncallStatus()
  const [minutes, setMinutes] = useState('60')
  const [operationReason, setOperationReason] = useState('Investigating the firing alert')
  const state = alertStateOf(alert)
  const evaluations = useAlertEvaluations(alert.rule_id, alert.evaluation_fingerprint)
  const receiptIncident = evaluations.data?.items
    .slice()
    .reverse()
    .find((item) => item.state === 'firing' && item.expectation.seasonal?.incident_id)?.expectation
    .seasonal?.incident_id
  const linkedIncidentID = permissions.includes('incident.read')
    ? (alert.incident_id ??
      receiptIncident ??
      linkedIncidentForAlert(alert, incidents.data ?? [])?.id)
    : undefined
  const canReadSelection = ['tags.read', 'test.read', 'metrics.read'].every((key) =>
    permissions.includes(key),
  )
  const selectionAccess = canReadSelection ? evaluations.data?.tag_selection_access : 'withheld'
  const workflow = useAlertWorkflow(alert.fingerprint, linkedIncidentID)
  const dependency = workflow.data?.dependency
  const operationReceipts = useMemo(() => {
    const receipts = [...(workflow.data?.operations ?? [])]
    const append = (
      response: AlertActionResponse | undefined,
      action: AlertWorkflowOperation['action'],
      expiresAt?: string,
    ) => {
      if (!response?.audit_ref || receipts.some((item) => item.audit_ref === response.audit_ref)) {
        return
      }
      receipts.push({
        action,
        actor: response.operation_actor,
        reason: response.operation_reason,
        started_at: response.operation_started_at,
        expires_at: expiresAt,
        delivery_status: 'not_applicable',
        audit_ref: response.audit_ref,
      })
    }
    append(ack.data, 'acknowledged')
    append(
      silence.data,
      silence.data?.silenced_until ? 'silenced' : 'unsilenced',
      silence.data?.silenced_until,
    )
    return receipts
  }, [ack.data, silence.data, workflow.data?.operations])
  const incidentHref = linkedIncidentID
    ? pivotHref('/incidents', {
        incidentId: linkedIncidentID,
        from: alert.since,
        to: alert.last_seen_at,
        filters: {},
        returnTo,
      })
    : undefined

  const act = (fn: () => Promise<unknown>, ok: string) => {
    void fn()
      .then(() => push({ tone: 'success', title: ok, message: alert.rule_name }))
      .catch((e) => push({ tone: 'danger', title: 'Action failed', message: (e as Error).message }))
  }

  return (
    <Modal open onClose={onClose} title={alert.rule_name}>
      <dl className={styles.kv}>
        <dt>State</dt>
        <dd>
          <Badge tone={stateTone(state)}>{state}</Badge>{' '}
          <Badge tone={severityTone(alert.severity)}>{alert.severity}</Badge>
        </dd>
        <dt>Reason</dt>
        <dd>{alert.reason}</dd>
        <dt>Metric</dt>
        <dd>
          {alert.metric === savedQueryAlertMetric
            ? 'Saved Explorer query'
            : alert.metric === pathHealthAlertMetric
              ? 'Owned path error climb'
              : alert.metric === seasonalFlowAlertMetric
                ? 'Seasonal saved flow measure'
                : alert.metric}
          {alert.labels && labelText(alert.labels) ? ` {${labelText(alert.labels)}}` : ''}
        </dd>
        <dt>Value</dt>
        <dd>
          {alert.metric === savedQueryAlertMetric
            ? alert.value === 1
              ? 'Condition met'
              : 'Condition not met'
            : alert.value_withheld
              ? 'Open the evaluation receipt with flow access'
              : alert.value}
        </dd>
        <dt>Firing since</dt>
        <dd>
          <DateTime value={alert.since} />
        </dd>
        {alert.silenced_until ? (
          <>
            <dt>Silenced until</dt>
            <dd>
              <DateTime value={alert.silenced_until} />
            </dd>
          </>
        ) : null}
        {alert.acked_by ? (
          <>
            <dt>Acknowledged</dt>
            <dd>
              {alert.acked_by} at <DateTime value={alert.acked_at} />
            </dd>
          </>
        ) : null}
        <dt>Evaluation actor</dt>
        <dd>probectl evaluator</dd>
        <dt>Evaluation reference</dt>
        <dd>
          <code>engine:{alert.fingerprint}</code>
        </dd>
      </dl>

      {!canWrite ? <p>Requires alert.write permission to silence or acknowledge alerts.</p> : null}
      <div className={styles.actionsRow}>
        <Field
          label="Operator reason"
          value={operationReason}
          onChange={(event) => setOperationReason(event.target.value)}
          hint="Stored with the durable operation and immutable audit receipt."
        />
        <Select
          label="Silence for"
          value={minutes}
          onChange={(e) => setMinutes(e.target.value)}
          options={[
            { value: '15', label: '15 minutes' },
            { value: '60', label: '1 hour' },
            { value: '240', label: '4 hours' },
            { value: '1440', label: '24 hours' },
          ]}
        />
        <Button
          variant="secondary"
          disabled={!canWrite || silence.isPending}
          onClick={() =>
            act(
              () =>
                silence.mutateAsync({
                  fingerprint: alert.fingerprint,
                  minutes: Number(minutes),
                  reason: operationReason,
                }),
              'Alert silenced',
            )
          }
        >
          Silence
        </Button>
        {alert.silenced_until ? (
          <Button
            variant="ghost"
            disabled={!canWrite || silence.isPending}
            onClick={() =>
              act(
                () =>
                  silence.mutateAsync({
                    fingerprint: alert.fingerprint,
                    minutes: 0,
                    reason: operationReason,
                  }),
                'Silence cleared',
              )
            }
          >
            Unsilence
          </Button>
        ) : null}
        <Button
          variant="secondary"
          disabled={!canWrite || ack.isPending || !!alert.acked_by}
          onClick={() =>
            act(
              () => ack.mutateAsync({ fingerprint: alert.fingerprint, reason: operationReason }),
              'Alert acknowledged',
            )
          }
        >
          {alert.acked_by ? 'Acknowledged' : 'Acknowledge'}
        </Button>
      </div>

      {incidents.isError ? (
        <ErrorState description="Could not load incident correlation for this alert." />
      ) : null}
      {oncall.isError ? (
        <ErrorState description="Could not load on-call connector readiness." />
      ) : null}

      {alert.metric === savedQueryAlertMetric ? <AlertQueryGroupPanel alert={alert} /> : null}
      <section className={styles.evaluations} aria-label="Alert evaluation timeline">
        <div className={styles.evaluationIntro}>
          <div>
            <h3>Why this alert fired</h3>
            <p className={styles.muted}>
              Server-authored threshold or baseline transitions for this authorized series. This is
              bounded evaluator math, not a generic event or log feed.
            </p>
          </div>
          {evaluations.data ? (
            <Badge tone={evaluations.data.freshness === 'current' ? 'success' : 'warning'}>
              {evaluations.data.freshness}
            </Badge>
          ) : null}
        </div>
        {evaluations.isLoading ? (
          <LoadingState label="Loading evaluation receipts…" />
        ) : evaluations.isError ? (
          <ErrorState description="Could not load this rule's tenant-scoped evaluation receipts." />
        ) : !evaluations.data?.persistence_running ? (
          <div className={styles.workflowBlocked} role="status">
            <strong>Evaluation history unavailable</strong>
            <span>
              The evaluator can still fire alerts, but the local Postgres receipt store is not
              running.
            </span>
          </div>
        ) : (
          <>
            {evaluations.data.freshness === 'stale' ? (
              <div className={styles.workflowBlocked} role="status">
                <strong>Evaluation history is stale</strong>
                <span>
                  The newest transition is older than two evaluator intervals. Check evaluator
                  readiness before treating it as current truth.
                </span>
              </div>
            ) : null}
            <ol
              className={styles.evaluationTimeline}
              aria-label="Deterministic evaluation receipts"
            >
              {evaluations.data.items.map((receipt) => (
                <li
                  key={`${receipt.fingerprint}:${receipt.observed_at}:${receipt.state}`}
                  className={styles.evaluationReceipt}
                >
                  <div className={styles.receiptHeading}>
                    <Badge tone={evaluationTone(receipt.state)}>
                      {receipt.state.replace('_', ' ')}
                    </Badge>
                    <DateTime value={receipt.observed_at} />
                  </div>
                  <strong>{receipt.reason}</strong>
                  <dl className={styles.evaluationFacts}>
                    <dt>Observed</dt>
                    <dd>
                      {receipt.expectation.seasonal?.exact?.current ??
                        receipt.observed_value?.toLocaleString() ??
                        (alert.value_withheld && receipt.state !== 'no_data'
                          ? 'Requires current flow source access'
                          : 'no data')}
                    </dd>
                    <dt>Expected</dt>
                    <dd>
                      {alert.value_withheld &&
                      !receipt.expectation.seasonal &&
                      !receipt.warmup_required
                        ? 'Requires current flow source access'
                        : evaluationExpectation(receipt.expectation)}
                    </dd>
                    <dt>Debounce</dt>
                    <dd>
                      {receipt.breach_count} / {receipt.required_breaches} breaches
                    </dd>
                    {selectionAccess === 'available' && receipt.tag_selection ? (
                      <>
                        <dt>Metadata revision used</dt>
                        <dd>{receipt.tag_selection.tag_revision}</dd>
                        <dt>Selection as of</dt>
                        <dd>
                          <DateTime value={receipt.tag_selection.as_of} />
                        </dd>
                      </>
                    ) : null}
                    {receipt.warmup_required ? (
                      <>
                        <dt>Warmup</dt>
                        <dd>
                          {receipt.warmup_samples ?? 0} / {receipt.warmup_required} samples
                        </dd>
                      </>
                    ) : null}
                  </dl>
                </li>
              ))}
            </ol>
            {evaluations.data.items.length === 0 ? (
              <p className={styles.muted}>
                No retained state transition exists for this series yet.
                {!evaluations.data.evaluator_running ? ' The tenant evaluator is not running.' : ''}
              </p>
            ) : null}
            {selectionAccess === 'withheld' ? (
              <p className={styles.muted}>
                Metadata selection evidence is withheld under current source read grants.
              </p>
            ) : null}
            <p className={styles.muted}>
              Retention: {evaluations.data.retention.max_per_series} per series,{' '}
              {evaluations.data.retention.max_per_rule} per rule,{' '}
              {evaluations.data.retention.expires_days} days.
              {evaluations.data.truncated ? ' This response was truncated to its read limit.' : ''}
            </p>
          </>
        )}
      </section>

      <section className={styles.workflow} aria-label="Alert operator workflow">
        <h3>Alert → postmortem workflow</h3>
        <p className={styles.muted}>
          Engine truth, durable operator actions, delivery receipts, and the linked incident in one
          place. An expired silence disappears from current state and evaluation visibly returns to
          firing.
        </p>
        {workflow.isLoading ? (
          <LoadingState label="Loading durable alert receipts…" />
        ) : workflow.isError ? (
          <div className={styles.workflowBlocked} role="alert">
            <strong>Workflow receipts unavailable</strong>
            <span>The alert still evaluates; retry from the active-alert list.</span>
          </div>
        ) : (
          <>
            {!workflow.data?.persistence_running ? (
              <div className={styles.workflowBlocked} role="status">
                <strong>Durable receipts blocked</strong>
                <Link to="/docs/api#alerting-setup">Wire the Postgres alert store</Link>
              </div>
            ) : null}
            {dependency ? (
              <section className={styles.postmortemContext} aria-label="Notification dependency">
                <h4>Notification dependency</h4>
                <Badge tone={dependency.state === 'held' ? 'info' : 'neutral'}>
                  {dependency.state.replace(/_/g, ' ')}
                </Badge>
                <p>{dependency.reason}</p>
                <span>Collection and detection remain active.</span>
                {dependency.as_of && dependency.fresh_until ? (
                  <span>
                    Checked <DateTime value={dependency.as_of} /> · evidence valid until{' '}
                    <DateTime value={dependency.fresh_until} />
                  </span>
                ) : null}
                {dependency.evidence_id ? <code>Evidence: {dependency.evidence_id}</code> : null}
                {(dependency.causes ?? []).map((cause) => (
                  <Link
                    key={cause.incident_id}
                    to={pivotHref('/incidents', {
                      incidentId: cause.incident_id,
                      from: cause.observed_at,
                      to: dependency.as_of ?? alert.last_seen_at,
                      filters: {},
                      returnTo,
                    })}
                  >
                    {dependency.state === 'held'
                      ? 'Held under upstream incident'
                      : 'Current upstream incident'}{' '}
                    {cause.incident_id}
                  </Link>
                ))}
              </section>
            ) : null}
            <ol className={styles.receipts} aria-label="Immutable alert operation receipts">
              {operationReceipts.map((operation) => {
                const expired =
                  operation.action === 'silenced' &&
                  operation.expires_at &&
                  Date.parse(operation.expires_at) <= Date.now() &&
                  !alert.silenced_until
                return (
                  <li key={operation.audit_ref}>
                    <div className={styles.receiptHeading}>
                      <Badge tone={expired ? 'neutral' : 'info'}>
                        {expired ? 'silence expired · firing resumed' : operation.action}
                      </Badge>
                      <code>{operation.audit_ref}</code>
                    </div>
                    <span>Actor: {operation.actor}</span>
                    <span>Reason: {operation.reason}</span>
                    <span>
                      Started: <DateTime value={operation.started_at} />
                    </span>
                    <span>
                      Expiry:{' '}
                      {operation.expires_at ? <DateTime value={operation.expires_at} /> : 'resolve'}
                    </span>
                    <span>Delivery: {operation.delivery_status}</span>
                  </li>
                )
              })}
            </ol>
            {operationReceipts.length === 0 ? (
              <p className={styles.muted}>No operator action receipts yet.</p>
            ) : null}

            <div className={styles.postmortemContext}>
              <h4>Linked incident + postmortem context</h4>
              {incidentHref && workflow.data?.incident ? (
                <>
                  <Link to={incidentHref}>Open incident &amp; postmortem context</Link>
                  <span>
                    {workflow.data.incident.id} · {workflow.data.incident.status}
                  </span>
                </>
              ) : (
                <>
                  <span>No tenant-authorized incident is linked yet.</span>
                  <Link to="/incidents">Inspect incident correlation</Link>
                </>
              )}
            </div>

            <div className={styles.deliveryReceipts} aria-label="On-call and ticket receipts">
              <h4>On-call / ticket receipt</h4>
              {(workflow.data?.deliveries ?? []).map((delivery) => (
                <div key={delivery.receipt_ref}>
                  <Badge tone={delivery.status === 'open' ? 'success' : 'neutral'}>
                    {delivery.status}
                  </Badge>
                  <span>{providerLabel(delivery.connector)}</span>
                  <span>External: {delivery.external_ref || 'accepted without external id'}</span>
                  <code>{delivery.receipt_ref}</code>
                </div>
              ))}
              {(workflow.data?.deliveries.length ?? 0) === 0 ? (
                <div className={styles.workflowBlocked} role="status">
                  <strong>
                    {oncall.data?.configured && workflow.data?.connector_running
                      ? 'Delivery pending or unavailable'
                      : 'Connector delivery blocked'}
                  </strong>
                  <Link to="/docs/api#oncall-setup">Configure or inspect notification routing</Link>
                </div>
              ) : null}
            </div>
          </>
        )}
      </section>
    </Modal>
  )
}

/** RuleForm creates or edits one alert rule (server-validated; errors surface
 *  inline via toast). */
function RuleForm({
  rule,
  preset,
  onClose,
}: {
  rule?: AlertRule
  /** The watch the operator picked; fills the condition so no metric name is needed. */
  preset?: RulePreset
  onClose: () => void
}) {
  const { t } = useI18n()
  const { push } = useToast()
  const save = useSaveAlertRule()
  const [name, setName] = useState(rule?.name ?? preset?.name ?? '')
  const [metric, setMetric] = useState(rule?.metric ?? preset?.metric ?? '')
  const [customMetric, setCustomMetric] = useState(!preset)
  const metricListID = useId()
  const [type, setType] = useState<AlertRule['type']>(rule?.type ?? preset?.type ?? 'threshold')
  const [trapOID, setTrapOID] = useState(rule?.trap?.trap_oid ?? '')
  const [clearTrapOID, setClearTrapOID] = useState(rule?.trap?.clear_trap_oid ?? '')
  const [trapDevice, setTrapDevice] = useState(rule?.trap?.device ?? '')
  const [varbindOID, setVarbindOID] = useState(rule?.trap?.varbind_oid ?? '')
  const [varbindValue, setVarbindValue] = useState(rule?.trap?.varbind_value ?? '')
  const [holdSeconds, setHoldSeconds] = useState(String(rule?.trap?.hold_seconds ?? '900'))
  const [comparison, setComparison] = useState(rule?.comparison ?? preset?.comparison ?? 'gt')
  const [threshold, setThreshold] = useState(String(rule?.threshold ?? preset?.threshold ?? '100'))
  const [windowN, setWindowN] = useState(String(rule?.window ?? preset?.window ?? '20'))
  const [sensitivity, setSensitivity] = useState(
    String(rule?.sensitivity ?? preset?.sensitivity ?? '3'),
  )
  const initialSide = rule
    ? rule.type === 'baseline'
      ? rule.comparison
      : undefined
    : preset?.type === 'baseline'
      ? preset.comparison
      : undefined
  const [baselineSide, setBaselineSide] = useState<'' | 'gt' | 'lt'>(
    initialSide === 'gt' || initialSide === 'lt' ? initialSide : '',
  )
  const [severity, setSeverity] = useState(rule?.severity ?? preset?.severity ?? 'warning')
  const [forN, setForN] = useState(String(rule?.for_n ?? preset?.forN ?? '1'))
  const [renotify, setRenotify] = useState(String((rule?.renotify_seconds ?? 0) / 60)) // minutes
  const [enabled, setEnabled] = useState(rule?.enabled ?? true)
  // A rule tells the channels chosen here by name. One that was written into the rule itself,
  // by an earlier version or through the API, stays until someone takes it out.
  const [told, setTold] = useState(
    (rule?.channels ?? []).flatMap((c) => (c.type === 'saved' && c.channel_id ? c.channel_id : [])),
  )
  const [inline, setInline] = useState((rule?.channels ?? []).filter((c) => c.type !== 'saved'))

  // The form has no field for label matchers. An update replaces the whole rule, so what the
  // form does not show is carried through unchanged.
  const keptMatch =
    rule?.match && Object.keys(rule.match).length > 0 ? rule.match : (preset?.match ?? undefined)

  // D-61: a trap rule watches the tenant's stored SNMP traps; empty optional
  // fields are omitted so the server applies its defaults.
  const trapMatch = (): AlertTrapMatch => ({
    trap_oid: trapOID.trim(),
    ...(clearTrapOID.trim() ? { clear_trap_oid: clearTrapOID.trim() } : {}),
    ...(trapDevice.trim() ? { device: trapDevice.trim() } : {}),
    ...(varbindOID.trim() ? { varbind_oid: varbindOID.trim(), varbind_value: varbindValue } : {}),
    hold_seconds: Number(holdSeconds) || 900,
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const input: AlertRuleInput = {
      name,
      metric,
      ...(keptMatch ? { match: keptMatch } : {}),
      enabled,
      type,
      severity,
      for_n: Number(forN) || 1,
      renotify_seconds: Math.round(Number(renotify) * 60) || 0,
      channels: [
        ...told.map((channel_id): ChannelSpec => ({ type: 'saved', channel_id })),
        ...inline,
      ],
      ...(type === 'threshold'
        ? { comparison: comparison, threshold: Number(threshold) }
        : type === 'baseline'
          ? {
              window: Number(windowN) || 20,
              sensitivity: Number(sensitivity) || 3,
              ...(baselineSide ? { comparison: baselineSide } : {}),
            }
          : { metric: '', match: undefined, trap: trapMatch() }),
    }
    save.mutate(
      { id: rule?.id, input },
      {
        onSuccess: (saved) => {
          push({
            tone: 'success',
            title: rule ? t('alerts.rule.updated') : t('alerts.rule.created'),
            message: saved.name,
          })
          onClose()
        },
        onError: (err) =>
          push({ tone: 'danger', title: t('alerts.rule.saveFailed'), message: err.message }),
      },
    )
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={rule ? t('alerts.rule.editTitle', { name: rule.name }) : t('alerts.rule.createTitle')}
    >
      <form onSubmit={submit} className={styles.formGrid}>
        <Field
          label={t('alerts.rule.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
        />
        <Select
          label={t('alerts.rule.type')}
          disabled={
            rule?.metric === savedQueryAlertMetric ||
            rule?.metric === pathHealthAlertMetric ||
            rule?.metric === seasonalFlowAlertMetric
          }
          value={type}
          onChange={(e) => setType(e.target.value as AlertRule['type'])}
          options={[
            { value: 'threshold', label: t('alerts.rule.typeThreshold') },
            { value: 'baseline', label: t('alerts.rule.typeBaseline') },
            { value: 'trap', label: t('alerts.rule.typeTrap') },
          ]}
        />
        {type !== 'trap' && preset && !customMetric ? (
          <div className={styles.watching} data-watching>
            <span className={styles.muted}>Watching</span>
            <strong>{preset.watching}</strong>
            <Button type="button" size="sm" variant="ghost" onClick={() => setCustomMetric(true)}>
              Use a custom metric
            </Button>
          </div>
        ) : type !== 'trap' ? (
          <>
            <Field
              label={t('alerts.rule.metric')}
              disabled={
                rule?.metric === savedQueryAlertMetric ||
                rule?.metric === pathHealthAlertMetric ||
                rule?.metric === seasonalFlowAlertMetric
              }
              value={metric}
              onChange={(e) => setMetric(e.target.value)}
              list={metricListID}
              required
              hint={watchMetricLabel(metric) ?? t('alerts.rule.metricHint')}
            />
            <datalist id={metricListID}>
              {WATCH_METRICS.map((m) => (
                <option key={m.metric} value={m.metric}>
                  {m.label} ({m.unit})
                </option>
              ))}
            </datalist>
          </>
        ) : null}
        {type === 'trap' ? (
          <>
            <Field
              label={t('alerts.rule.trapOid')}
              value={trapOID}
              onChange={(e) => setTrapOID(e.target.value)}
              required
              hint={t('alerts.rule.trapOidHint')}
            />
            <Field
              label={t('alerts.rule.clearTrapOid')}
              value={clearTrapOID}
              onChange={(e) => setClearTrapOID(e.target.value)}
              hint={t('alerts.rule.clearTrapOidHint')}
            />
            <Field
              label={t('alerts.rule.trapDevice')}
              value={trapDevice}
              onChange={(e) => setTrapDevice(e.target.value)}
              hint={t('alerts.rule.trapDeviceHint')}
            />
            <Field
              label={t('alerts.rule.varbindOid')}
              value={varbindOID}
              onChange={(e) => setVarbindOID(e.target.value)}
              hint={t('alerts.rule.varbindOidHint')}
            />
            <Field
              label={t('alerts.rule.varbindValue')}
              value={varbindValue}
              onChange={(e) => setVarbindValue(e.target.value)}
              hint={t('alerts.rule.varbindValueHint')}
            />
            <Field
              label={t('alerts.rule.holdSeconds')}
              type="number"
              value={holdSeconds}
              onChange={(e) => setHoldSeconds(e.target.value)}
              hint={t('alerts.rule.holdSecondsHint')}
            />
          </>
        ) : type === 'threshold' ? (
          <>
            <Select
              label={t('alerts.rule.comparison')}
              disabled={
                rule?.metric === savedQueryAlertMetric || rule?.metric === pathHealthAlertMetric
              }
              value={comparison}
              onChange={(e) => setComparison(e.target.value as typeof comparison)}
              options={[
                { value: 'gt', label: t('alerts.rule.comparisonGt') },
                { value: 'gte', label: t('alerts.rule.comparisonGte') },
                { value: 'lt', label: t('alerts.rule.comparisonLt') },
                { value: 'lte', label: t('alerts.rule.comparisonLte') },
              ]}
            />
            <Field
              label={t('alerts.rule.threshold')}
              disabled={
                rule?.metric === savedQueryAlertMetric || rule?.metric === pathHealthAlertMetric
              }
              type="number"
              step="any"
              value={threshold}
              onChange={(e) => setThreshold(e.target.value)}
              required
              hint={preset?.thresholdUnit ?? WATCH_METRICS.find((m) => m.metric === metric)?.unit}
            />
          </>
        ) : (
          <>
            <Select
              label={t('alerts.rule.baselineSide')}
              value={baselineSide}
              onChange={(e) => setBaselineSide(e.target.value as '' | 'gt' | 'lt')}
              options={[
                { value: '', label: t('alerts.rule.baselineEither') },
                { value: 'gt', label: t('alerts.rule.baselineAbove') },
                { value: 'lt', label: t('alerts.rule.baselineBelow') },
              ]}
            />
            <Field
              label={t('alerts.rule.windowSamples')}
              type="number"
              value={windowN}
              onChange={(e) => setWindowN(e.target.value)}
              hint={t('alerts.rule.windowHint')}
            />
            <Field
              label={t('alerts.rule.sensitivity')}
              type="number"
              value={sensitivity}
              onChange={(e) => setSensitivity(e.target.value)}
              hint={t('alerts.rule.sensitivityHint')}
            />
          </>
        )}
        <Select
          label={t('alerts.rule.severity')}
          value={severity}
          onChange={(e) => setSeverity(e.target.value as typeof severity)}
          options={[
            { value: 'info', label: t('alerts.rule.severityInfo') },
            { value: 'warning', label: t('alerts.rule.severityWarning') },
            { value: 'critical', label: t('alerts.rule.severityCritical') },
          ]}
        />
        <Field
          label={t('alerts.rule.forEvaluations')}
          type="number"
          value={forN}
          onChange={(e) => setForN(e.target.value)}
          hint={t('alerts.rule.forEvaluationsHint')}
        />
        <label className={styles.check}>
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />{' '}
          {t('alerts.rule.enabled')}
        </label>
        <Field
          label={t('alerts.rule.renotify')}
          type="number"
          min={0}
          step="any"
          value={renotify}
          onChange={(e) => setRenotify(e.target.value)}
          hint={t('alerts.rule.renotifyHint')}
        />
        <div className={styles.formSection}>
          <ChannelPicker value={told} onChange={setTold} />
          {inline.length > 0 ? (
            <p className={styles.muted}>
              {t('alerts.rule.inline', { channels: inline.map(channelLabel).join(', ') })}{' '}
              <Button type="button" size="sm" variant="ghost" onClick={() => setInline([])}>
                {t('alerts.rule.inline.remove')}
              </Button>
            </p>
          ) : null}
          {keptMatch ? (
            <p className={styles.muted}>
              {t('alerts.rule.only', {
                match: Object.entries(keptMatch)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(', '),
              })}
            </p>
          ) : null}
        </div>
        <div className={styles.actionsRow}>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {rule ? t('alerts.rule.saveChanges') : t('alerts.rule.createRule')}
          </Button>
          <Button type="button" variant="ghost" onClick={onClose}>
            {t('alerts.rule.cancel')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function TextAreaField({
  label,
  value,
  onChange,
  placeholder,
  hint,
}: {
  label: string
  value: string
  onChange: (value: string) => void
  placeholder?: string
  hint?: string
}) {
  const id = useId()
  const hintId = `${id}-hint`
  return (
    <div className={styles.textareaField}>
      <label className={styles.textareaLabel} htmlFor={id}>
        {label}
      </label>
      <textarea
        id={id}
        className={styles.textarea}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-describedby={hint ? hintId : undefined}
      />
      {hint ? (
        <p id={hintId} className={styles.muted}>
          {hint}
        </p>
      ) : null}
    </div>
  )
}

function MaintenanceWindowForm({
  window,
  onClose,
}: {
  window?: MaintenanceWindow
  onClose: () => void
}) {
  const { push } = useToast()
  const save = useSaveMaintenanceWindow()
  const localZone = detectedTimeZone()
  const zoneOptions =
    localZone === 'UTC'
      ? [{ value: 'UTC', label: 'UTC' }]
      : [
          { value: localZone, label: localZone },
          { value: 'UTC', label: 'UTC' },
        ]
  const [name, setName] = useState(window?.name ?? '')
  const [startsAt, setStartsAt] = useState(dateTimeInputValue(window?.starts_at))
  const [endsAt, setEndsAt] = useState(dateTimeInputValue(window?.ends_at))
  const [timezone, setTimezone] = useState(localZone)
  const [recurrence, setRecurrence] = useState<MaintenanceRecurrence | 'none'>(
    window?.recurrence || 'none',
  )
  const rules = useAlertRules()
  const [ruleIDs, setRuleIDs] = useState(window?.rule_ids ?? [])
  const [match, setMatch] = useState(formatMatch(window?.match))
  const [reason, setReason] = useState(window?.reason ?? '')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const input: MaintenanceWindowInput = {
      id: window?.id,
      name: name.trim(),
      starts_at: dateTimeInputToISO(startsAt, timezone),
      ends_at: dateTimeInputToISO(endsAt, timezone),
      recurrence: recurrence === 'none' ? undefined : recurrence,
      rule_ids: ruleIDs,
      match: parseMatch(match),
      reason: reason.trim(),
    }
    save.mutate(input, {
      onSuccess: (saved) => {
        push({
          tone: 'success',
          title: window ? 'Window updated' : 'Window scheduled',
          message: saved.name,
        })
        onClose()
      },
      onError: (err) => push({ tone: 'danger', title: 'Save failed', message: err.message }),
    })
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={window ? `Edit window: ${window.name}` : 'Schedule maintenance window'}
    >
      <form onSubmit={submit} className={styles.formGrid}>
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required />
        <div className={styles.inlineGrid}>
          <Field
            label="Starts at"
            type="datetime-local"
            value={startsAt}
            onChange={(e) => setStartsAt(e.target.value)}
            required
          />
          <Field
            label="Ends at"
            type="datetime-local"
            value={endsAt}
            onChange={(e) => setEndsAt(e.target.value)}
            required
          />
        </div>
        <div className={styles.inlineGrid}>
          <Select
            label="Time zone"
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
            options={zoneOptions}
          />
          <Select
            label="Recurrence"
            value={recurrence}
            onChange={(e) => setRecurrence(e.target.value as MaintenanceRecurrence | 'none')}
            options={[
              { value: 'none', label: 'One-time' },
              { value: 'daily', label: 'Daily' },
              { value: 'weekly', label: 'Weekly' },
            ]}
          />
        </div>
        <fieldset className="flex flex-col gap-2">
          <legend className="pb-2 font-semibold">Which rules stay quiet</legend>
          <p className={styles.muted}>Every rule, unless you tick some.</p>
          {rules.isError ? <ErrorState description="Could not load the rules." /> : null}
          <div className="flex max-h-48 flex-col gap-2 overflow-auto">
            {(rules.data ?? []).map((rule) => (
              <label key={rule.id} className={styles.check}>
                <input
                  type="checkbox"
                  checked={ruleIDs.includes(rule.id)}
                  onChange={(e) =>
                    setRuleIDs(
                      e.target.checked
                        ? [...ruleIDs, rule.id]
                        : ruleIDs.filter((id) => id !== rule.id),
                    )
                  }
                />{' '}
                {rule.name}
              </label>
            ))}
          </div>
        </fieldset>
        <details open={match !== ''}>
          <summary>Only for some targets</summary>
          <TextAreaField
            label="Match labels"
            value={match}
            onChange={setMatch}
            placeholder="target=db"
            hint="One key=value per line, as an alert's details show them."
          />
        </details>
        <TextAreaField label="Reason" value={reason} onChange={setReason} />
        <div className={styles.actionsRow}>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {window ? 'Save window' : 'Schedule window'}
          </Button>
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  )
}

type StateFilter = 'all' | 'firing' | 'silenced' | 'acked'
type SeverityFilter = 'all' | 'info' | 'warning' | 'critical'

const ALERT_DETAIL_PARAM = 'alert'
const ALERT_CONTEXT_PARAMS = [
  'alert_q',
  'alert_state',
  'alert_severity',
  ALERT_DETAIL_PARAM,
] as const

/** AlertsPage is the S16 alerting surface (S-FE1): the engine's firing alerts
 *  (filter, detail, silence, acknowledge) over the durable rule config. */
export function AlertsPage() {
  const { permissions, tenant, user } = useAuth()
  const navigate = useNavigate()
  const metadataScope = JSON.stringify([tenant.id, user.id, permissions.slice().sort()])
  const canReadMetadata = ['alert.read', 'tags.read', 'test.read', 'metrics.read'].every((key) =>
    permissions.includes(key),
  )
  const canWrite = permissions.includes('alert.write')
  const active = useActiveAlerts()
  const rules = useAlertRules()
  const maintenance = useMaintenanceWindows()
  const del = useDeleteAlertRule()
  const delMaintenance = useDeleteMaintenanceWindow()
  const { push } = useToast()
  // WEB-21: deletes require an explicit confirmation step, not a single click.
  const [confirming, setConfirming] = useState<{
    kind: 'rule' | 'window'
    id: string
    name: string
  } | null>(null)
  const [params, setParams] = useSearchParams()
  const defaults = { alert_q: '', alert_state: 'all', alert_severity: 'all' }
  const query = filterValue(params, 'alert_q')
  const stateFilter = filterValue(params, 'alert_state', 'all') as StateFilter
  const severityFilter = filterValue(params, 'alert_severity', 'all') as SeverityFilter
  const setFilter = (patch: Record<string, string>) =>
    setURLFilters(params, setParams, defaults, patch)
  const [editing, setEditing] = useState<AlertRule | null>(null)
  const [metadataEditing, setMetadataEditing] = useState<{ rule: AlertRule; scope: string } | null>(
    null,
  )
  const [queryEditing, setQueryEditing] = useState<AlertRule | true | null>(null)
  const [pathEditing, setPathEditing] = useState<AlertRule | true | null>(null)
  const [seasonalEditing, setSeasonalEditing] = useState<{
    rule?: AlertRule
    scope: string
  } | null>(null)
  const [dependencyEditing, setDependencyEditing] = useState<{
    rule: AlertRule
    scope: string
  } | null>(null)
  const [creating, setCreating] = useState(false)
  const [trafficRule, setTrafficRule] = useState(false)
  const [choosing, setChoosing] = useState(false)
  const [creatingPreset, setCreatingPreset] = useState<RulePreset | null>(null)
  const [editingWindow, setEditingWindow] = useState<MaintenanceWindow | null>(null)
  const [creatingWindow, setCreatingWindow] = useState(false)
  const [codeExport, setCodeExport] = useState<{ title: string; code: string } | null>(null)
  const maintenanceWindows = maintenance.data?.items ?? []
  const activeItems = active.data?.items
  const evaluatorInactive =
    active.data?.evaluator_running === false || maintenance.data?.evaluator_running === false

  const items = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return (activeItems ?? []).filter((a) => {
      const haystack = [a.rule_name, a.metric, labelText(a.labels), a.reason]
        .join(' ')
        .toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (stateFilter === 'all' || alertStateOf(a) === stateFilter) &&
        (severityFilter === 'all' || a.severity === severityFilter)
      )
    })
  }, [activeItems, query, stateFilter, severityFilter])

  // Use the tenant-neutral evaluation fingerprint as a bounded URL handle so
  // browser history and incident return links can restore the same workflow.
  // The raw alert fingerprint includes labels (including tenant_id), so it must
  // never be used in browser-visible state.
  const detailEvaluationFingerprint = params.get(ALERT_DETAIL_PARAM)
  const detailAlert =
    activeItems?.find((a) => a.evaluation_fingerprint === detailEvaluationFingerprint) ?? null
  const detailReturnParams = new URLSearchParams()
  ALERT_CONTEXT_PARAMS.forEach((key) => {
    const value = params.get(key)
    if (value) detailReturnParams.set(key, value)
  })
  const detailReturnQuery = detailReturnParams.toString()
  const detailReturnTo = `/alerts${detailReturnQuery ? `?${detailReturnQuery}` : ''}`

  const openAlertDetail = (alert: ActiveAlert) => {
    const next = new URLSearchParams(params)
    next.set(ALERT_DETAIL_PARAM, alert.evaluation_fingerprint)
    setParams(next)
  }

  const closeAlertDetail = () => {
    const next = new URLSearchParams(params)
    next.delete(ALERT_DETAIL_PARAM)
    setParams(next, { replace: true })
  }

  useEffect(() => {
    if (params.get('task') !== 'schedule-maintenance') return
    setCreatingWindow(true)
    const next = new URLSearchParams(params)
    next.delete('task')
    setParams(next, { replace: true })
  }, [params, setParams])

  useEffect(() => {
    if (params.get('task') !== 'silence-alert' || items.length === 0) return
    const next = new URLSearchParams(params)
    next.delete('task')
    next.set(ALERT_DETAIL_PARAM, items[0].evaluation_fingerprint)
    setParams(next, { replace: true })
  }, [items, params, setParams])

  const silence = useSilenceAlert()
  const mute = (a: ActiveAlert, minutes: number) =>
    silence.mutate(
      { fingerprint: a.fingerprint, minutes },
      {
        onSuccess: () =>
          push({
            tone: 'success',
            title:
              minutes === 0 ? 'Unmuted' : minutes === 60 ? 'Muted for an hour' : 'Muted for a day',
            message: a.rule_name,
          }),
        onError: (e) => push({ tone: 'danger', title: 'That did not work', message: e.message }),
      },
    )

  const canAsk = permissions.includes('ai.query')
  const askWhy = (a: ActiveAlert) => {
    const about = alertSubject(a)
    const target = a.labels?.server_address ?? a.labels?.device ?? ''
    const question =
      about === a.rule_name
        ? `Why does "${about}" fire?`
        : `Why does "${a.rule_name}" fire on ${about}?`
    void navigate(`/ask?${new URLSearchParams({ question, ...(target ? { target } : {}) })}`)
  }

  const activeColumns: Column<ActiveAlert>[] = [
    {
      key: 'state',
      header: 'State',
      render: (a) => {
        const activeWindows = activeMaintenanceForAlert(a, maintenanceWindows)
        return (
          <span className={styles.badgeStack}>
            <Badge tone={stateTone(alertStateOf(a))}>{alertStateOf(a)}</Badge>
            {activeWindows.length > 0 ? <Badge tone="info">maintenance</Badge> : null}
          </span>
        )
      },
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (a) => <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>,
    },
    { key: 'rule', header: 'Rule', render: (a) => a.rule_name },
    {
      key: 'series',
      header: 'What',
      render: (a) => (
        <span title={labelText(a.labels)}>
          {alertSubject(a) === a.rule_name ? watchedThing(a.metric) : alertSubject(a)}
          {alertSubject(a) === a.rule_name ? null : (
            <span className="block text-caption text-muted-foreground">{alertReading(a)}</span>
          )}
        </span>
      ),
    },
    { key: 'since', header: 'Since', render: (a) => <DateTime value={a.since} /> },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (a) => (
        <span className="inline-flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            aria-label={`Details for ${a.rule_name}`}
            onClick={() => openAlertDetail(a)}
          >
            Details
          </Button>
          {canWrite || canAsk ? (
            <RowActionsMenu
              label={`Actions for ${a.rule_name}`}
              actions={[
                ...(canAsk ? [{ label: 'Ask why', onSelect: () => askWhy(a) }] : []),
                ...(!canWrite
                  ? []
                  : a.silenced_until
                    ? [{ label: 'Unmute', onSelect: () => mute(a, 0) }]
                    : [
                        { label: 'Mute for an hour', onSelect: () => mute(a, 60) },
                        { label: 'Mute for a day', onSelect: () => mute(a, 1440) },
                      ]),
              ]}
            />
          ) : null}
        </span>
      ),
    },
  ]

  const channels = useNotificationChannels() // api-error-covered: channels — the channels card says that they did not load
  const channelNames = new Map((channels.data?.items ?? []).map((c) => [c.id, c.name]))
  const tellsWhom = (r: AlertRule) =>
    (r.channels ?? []).map((c) =>
      c.type === 'saved' && channels.data
        ? (channelNames.get(c.channel_id ?? '') ?? CHANNEL_KINDS.saved)
        : c.type === 'saved'
          ? '…'
          : channelLabel(c),
    )

  const ruleActions = (r: AlertRule): RowAction[] => {
    const query = r.metric === savedQueryAlertMetric
    const path = r.metric === pathHealthAlertMetric
    const flow = r.metric === seasonalFlowAlertMetric
    const actions: RowAction[] = [
      { label: 'Edit', onSelect: () => setEditing(r), disabled: !canWrite },
    ]
    if (query) actions.push({ label: 'Change the flow query', onSelect: () => setQueryEditing(r) })
    if (path) actions.push({ label: 'Change the path', onSelect: () => setPathEditing(r) })
    if (
      r.type === 'baseline' &&
      !r.has_tag_filter &&
      !r.has_dependency_policy &&
      (canWrite ||
        (permissions.includes('alert.read') &&
          (flow
            ? permissions.includes('flow.read') && permissions.includes('ai.query')
            : permissions.includes('metrics.read'))))
    )
      actions.push({
        label: r.has_seasonal_source
          ? 'Change the usual pattern'
          : 'Learn a daily or weekly pattern',
        onSelect: () => setSeasonalEditing({ rule: r, scope: metadataScope }),
      })
    if (
      !query &&
      !path &&
      !flow &&
      r.type !== 'trap' &&
      !r.has_seasonal_source &&
      (canReadMetadata || canWrite)
    )
      actions.push({
        label: r.has_tag_filter ? 'Change the tests it watches' : 'Only for tests with a tag',
        onSelect: () => setMetadataEditing({ rule: r, scope: metadataScope }),
      })
    if (!flow && !r.has_seasonal_source && (permissions.includes('alert.read') || canWrite))
      actions.push({
        label: r.has_dependency_policy
          ? 'Change what it depends on'
          : 'Hold it when a device upstream fails',
        onSelect: () => setDependencyEditing({ rule: r, scope: metadataScope }),
      })
    if (!r.has_seasonal_source)
      actions.push({
        label: 'View as YAML',
        onSelect: () =>
          path
            ? setPathEditing(r)
            : setCodeExport({ title: `Export as code: ${r.name}`, code: alertRuleAsCode(r) }),
      })
    actions.push({
      label: 'Delete',
      tone: 'danger',
      disabled: !canWrite,
      onSelect: () => setConfirming({ kind: 'rule', id: r.id, name: r.name }),
    })
    return actions
  }

  const ruleColumns: Column<AlertRule>[] = [
    { key: 'name', header: 'Name', render: (r) => <strong>{r.name}</strong> },
    {
      key: 'metric',
      header: 'Fires when',
      render: (r) => (
        <span title={r.metric}>
          {fallsToZero(r) ?? watchedThing(r.metric)}
          {fallsToZero(r) ? null : (
            <span className="block text-caption text-muted-foreground">{ruleCondition(r)}</span>
          )}
        </span>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (r) => <Badge tone={severityTone(r.severity)}>{r.severity}</Badge>,
    },
    {
      key: 'delivery',
      header: 'Tells',
      render: (r) => {
        const names = tellsWhom(r)
        return names.length > 0 ? (
          names.join(', ')
        ) : (
          <span className="text-muted-foreground">nobody</span>
        )
      },
    },
    {
      key: 'enabled',
      header: 'State',
      render: (r) => (
        <Badge tone={r.enabled ? 'success' : 'neutral'}>{r.enabled ? 'on' : 'off'}</Badge>
      ),
    },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (r) => <RowActionsMenu label={`Actions for ${r.name}`} actions={ruleActions(r)} />,
    },
  ]

  const maintenanceColumns: Column<MaintenanceWindow>[] = [
    {
      key: 'name',
      header: 'Name',
      render: (w) => (
        <span className={styles.badgeStack}>
          <span>{w.name}</span>
          <Badge tone={w.recurrence ? 'info' : 'neutral'}>{recurrenceLabel(w.recurrence)}</Badge>
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (w) => {
        const until = activeWindowEnd(w)
        return until ? (
          <Badge tone="success">active</Badge>
        ) : (
          <Badge tone="neutral">scheduled</Badge>
        )
      },
    },
    {
      key: 'window',
      header: 'Window',
      render: (w) => (
        <span className={styles.dateRange}>
          <DateTime value={w.starts_at} />
          <span>to</span>
          <DateTime value={w.ends_at} />
        </span>
      ),
    },
    {
      key: 'scope',
      header: 'Quiet',
      render: (w) => maintenanceScope(w, rules.data ?? []),
    },
    { key: 'reason', header: 'Reason', render: (w) => w.reason || 'none' },
    { key: 'actor', header: 'Actor', render: (w) => w.created_by || 'unavailable' },
    {
      key: 'audit',
      header: 'Audit reference',
      render: (w) => (w.audit_ref ? <code>{w.audit_ref}</code> : 'persistence unavailable'),
    },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (w) => (
        <>
          <Button
            size="sm"
            variant="ghost"
            disabled={!canWrite}
            onClick={() => setEditingWindow(w)}
          >
            Edit
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() =>
              setCodeExport({
                title: `Export as code: ${w.name}`,
                code: maintenanceWindowAsCode(w),
              })
            }
          >
            View as YAML
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={!canWrite}
            onClick={() => setConfirming({ kind: 'window', id: w.id, name: w.name })}
          >
            Delete
          </Button>
        </>
      ),
    },
  ]

  return (
    <Page title="Alerts" subtitle="What is wrong now, what to watch for, and who hears about it.">
      <div className={styles.stack}>
        {!canWrite ? (
          <p>
            Requires alert.write permission to create, edit, or delete rules and maintenance
            windows.
          </p>
        ) : null}
        {evaluatorInactive ? (
          <section
            role="alert"
            aria-labelledby="alerting-inactive-title"
            className={styles.inactiveBanner}
          >
            <div className={styles.inactiveHeading}>
              <Badge tone="warning" className="text-foreground">
                alerting inactive
              </Badge>
              <strong id="alerting-inactive-title">Stored rules will not fire</strong>
            </div>
            <p>
              This control plane has no query-capable TSDB backend wired. Rules remain editable, but
              they are not evaluated and cannot create firing alerts or notifications.
            </p>
            <Link to="/docs/api#alerting-setup">Open alerting setup docs</Link>
          </section>
        ) : null}
        <Card>
          <CardHeader title="Active alerts" />
          <CardBody>
            {/* Filters ride as a full-width toolbar above the table (the
                incidents pattern) — never a side rail squeezing the card. */}
            <div className={styles.tableFilters}>
              <FilterBar>
                <Field
                  label="Find"
                  value={query}
                  onChange={(e) => setFilter({ alert_q: e.target.value })}
                  placeholder="rule, metric, target"
                />
                <Select
                  label="State"
                  value={stateFilter}
                  onChange={(e) => setFilter({ alert_state: e.target.value })}
                  options={[
                    { value: 'all', label: 'All states' },
                    { value: 'firing', label: 'Firing' },
                    { value: 'silenced', label: 'Silenced' },
                    { value: 'acked', label: 'Acknowledged' },
                  ]}
                />
                <Select
                  label="Severity"
                  value={severityFilter}
                  onChange={(e) => setFilter({ alert_severity: e.target.value })}
                  options={[
                    { value: 'all', label: 'All severities' },
                    { value: 'critical', label: 'Critical' },
                    { value: 'warning', label: 'Warning' },
                    { value: 'info', label: 'Info' },
                  ]}
                />
                <SavedViews
                  surface="alerts"
                  filters={filtersForSave(params, defaults)}
                  onApply={(filters) =>
                    setURLFilters(params, setParams, defaults, {
                      alert_q: filters.alert_q ?? '',
                      alert_state: filters.alert_state ?? 'all',
                      alert_severity: filters.alert_severity ?? 'all',
                    })
                  }
                  placeholder="Critical database"
                />
              </FilterBar>
            </div>
            {active.isLoading ? (
              <LoadingState label="Loading active alerts…" />
            ) : active.isError ? (
              <ErrorState description="Could not load active alerts." />
            ) : (
              <Table
                caption="Active alerts"
                columns={activeColumns}
                rows={items}
                rowKey={(a) => a.fingerprint}
                empty={
                  <EmptyState
                    title="No active alerts"
                    description="Nothing is firing for this tenant."
                  />
                }
              />
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Alert rules"
            actions={
              <>
                <Button disabled={!canWrite} onClick={() => setChoosing(true)}>
                  Create rule
                </Button>
              </>
            }
          />
          <CardBody>
            {rules.isLoading ? (
              <LoadingState label="Loading rules…" />
            ) : rules.isError ? (
              <ErrorState description="Could not load alert rules." />
            ) : (
              <Table
                caption="Alert rules"
                columns={ruleColumns}
                rows={rules.data ?? []}
                rowKey={(r) => r.id}
                empty={
                  <EmptyState
                    title="No alert rules"
                    description="Create a rule to hear when something goes wrong."
                  />
                }
              />
            )}
          </CardBody>
        </Card>

        <NotificationChannelsCard />

        <Card>
          <CardHeader
            title="Maintenance windows"
            actions={
              <Button disabled={!canWrite} onClick={() => setCreatingWindow(true)}>
                Schedule window
              </Button>
            }
          />
          <CardBody>
            {maintenance.isLoading ? (
              <LoadingState label="Loading maintenance windows…" />
            ) : maintenance.isError ? (
              <ErrorState description="Could not load maintenance windows." />
            ) : (
              <Table
                caption="Maintenance windows"
                columns={maintenanceColumns}
                rows={maintenanceWindows}
                rowKey={(w) => w.id}
                empty={
                  <EmptyState
                    title="No maintenance windows"
                    description="Scheduled suppressions for planned work appear here."
                  />
                }
              />
            )}
          </CardBody>
        </Card>

        <OncallRoutingCard />
      </div>
      {detailAlert ? (
        <ActiveAlertDetail
          alert={detailAlert}
          onClose={closeAlertDetail}
          returnTo={detailReturnTo}
        />
      ) : null}
      {queryEditing ? (
        <AlertQuerySourceDialog
          rule={queryEditing === true ? undefined : queryEditing}
          onClose={() => setQueryEditing(null)}
        />
      ) : null}
      {pathEditing ? (
        <AlertPathHealthSourceDialog
          rule={pathEditing === true ? undefined : pathEditing}
          onClose={() => setPathEditing(null)}
        />
      ) : null}
      {seasonalEditing?.scope === metadataScope ? (
        <AlertSeasonalSourceDialog
          key={seasonalEditing.scope}
          rule={seasonalEditing.rule}
          onClose={() => setSeasonalEditing(null)}
        />
      ) : null}
      {choosing ? (
        <WatchChooser
          allowSeasonal={
            canWrite && permissions.includes('flow.read') && permissions.includes('ai.query')
          }
          onClose={() => setChoosing(false)}
          onChoose={(kind, subject) => {
            setChoosing(false)
            if (kind === 'traffic-rate') return setTrafficRule(true)
            if (kind === 'flow-query') return setQueryEditing(true)
            if (kind === 'path-errors') return setPathEditing(true)
            if (kind === 'seasonal-flow') return setSeasonalEditing({ scope: metadataScope })
            setCreatingPreset(presetFor(kind, subject))
            setCreating(true)
          }}
        />
      ) : null}
      {trafficRule ? <TrafficRuleDialog onClose={() => setTrafficRule(false)} /> : null}
      {creating ? (
        <RuleForm
          preset={creatingPreset ?? undefined}
          onClose={() => {
            setCreating(false)
            setCreatingPreset(null)
          }}
        />
      ) : null}
      {editing ? <RuleForm rule={editing} onClose={() => setEditing(null)} /> : null}
      {metadataEditing?.scope === metadataScope ? (
        <AlertTagFilterDialog
          rule={metadataEditing.rule}
          onClose={() => setMetadataEditing(null)}
        />
      ) : null}
      {dependencyEditing?.scope === metadataScope ? (
        <AlertDependencyDialog
          rule={dependencyEditing.rule}
          onClose={() => setDependencyEditing(null)}
        />
      ) : null}
      {creatingWindow ? <MaintenanceWindowForm onClose={() => setCreatingWindow(false)} /> : null}
      {editingWindow ? (
        <MaintenanceWindowForm window={editingWindow} onClose={() => setEditingWindow(null)} />
      ) : null}
      {codeExport ? (
        <Modal open onClose={() => setCodeExport(null)} title={codeExport.title}>
          <CodeExportPanel title="View as YAML" code={codeExport.code} />
        </Modal>
      ) : null}
      <ConfirmDialog
        open={confirming !== null}
        title={
          confirming?.kind === 'window'
            ? `Delete maintenance window ${confirming.name}`
            : `Delete alert rule ${confirming?.name ?? ''}`
        }
        confirmLabel="Delete"
        busyLabel="Deleting…"
        pending={del.isPending || delMaintenance.isPending}
        onClose={() => setConfirming(null)}
        onConfirm={() => {
          if (!confirming) return
          if (confirming.kind === 'rule') {
            del.mutate(confirming.id, {
              onSuccess: () =>
                push({ tone: 'success', title: 'Rule deleted', message: confirming.name }),
              onError: (e) => push({ tone: 'danger', title: 'Delete failed', message: e.message }),
            })
          } else {
            delMaintenance.mutate(confirming.id, {
              onSuccess: () =>
                push({ tone: 'success', title: 'Window deleted', message: confirming.name }),
              onError: (e) => push({ tone: 'danger', title: 'Delete failed', message: e.message }),
            })
          }
          setConfirming(null)
        }}
      >
        This permanently removes{' '}
        {confirming?.kind === 'window' ? 'maintenance window' : 'alert rule'}{' '}
        <strong>{confirming?.name}</strong>. This cannot be undone.
      </ConfirmDialog>
    </Page>
  )
}

function OncallRoutingCard() {
  const { permissions } = useAuth()
  const canTest = permissions.includes('incident.write')
  const status = useOncallStatus()
  const testConnector = useTestOncallConnector()
  const { push } = useToast()

  const outboundColumns: Column<OncallOutboundConnector>[] = [
    { key: 'provider', header: 'Provider', render: (c) => providerLabel(c.provider) },
    {
      key: 'route',
      header: 'Tenant routing',
      render: (c) => (
        <Badge tone={c.tenant_routed ? 'success' : 'danger'}>
          {c.tenant_routed ? 'current tenant' : 'not scoped'}
        </Badge>
      ),
    },
    {
      key: 'endpoint',
      header: 'Endpoint',
      render: (c) => c.endpoint_host || 'configured, redacted',
    },
    {
      key: 'tls',
      header: 'TLS',
      render: (c) => (
        <Badge tone={c.endpoint_tls_configured ? 'success' : 'warning'}>
          {c.endpoint_tls_configured ? 'https' : 'loopback/dev'}
        </Badge>
      ),
    },
    {
      key: 'secret',
      header: 'Credential',
      render: (c) => (
        <Badge tone={c.credential_configured ? 'success' : 'neutral'}>
          {c.credential_configured ? 'configured' : 'not used'}
        </Badge>
      ),
    },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (c) => (
        <Button
          size="sm"
          variant="secondary"
          disabled={!canTest || testConnector.isPending}
          onClick={() =>
            testConnector.mutate(c.id, {
              onSuccess: (r) =>
                push({
                  tone: 'success',
                  title: 'Connector test sent',
                  message: `${providerLabel(r.provider)} ${r.status ?? ''}`.trim(),
                }),
              onError: (err) =>
                push({ tone: 'danger', title: 'Connector test failed', message: err.message }),
            })
          }
        >
          Test
        </Button>
      ),
    },
  ]

  const inboundColumns: Column<OncallInboundWebhook>[] = [
    { key: 'id', header: 'ID', render: (c) => c.id },
    { key: 'provider', header: 'Provider', render: (c) => providerLabel(c.provider) },
    { key: 'path', header: 'Webhook path', render: (c) => c.path },
    {
      key: 'secret',
      header: 'Credential',
      render: (c) => (
        <Badge tone={c.credential_configured ? 'success' : 'danger'}>
          {c.credential_configured ? 'configured' : 'missing'}
        </Badge>
      ),
    },
  ]

  return (
    <Card>
      <CardHeader
        title="Tickets and paging"
        description="Connections that this server's operator set up: they open a ticket or page someone for every incident, and close it again."
      />
      <CardBody>
        {!canTest ? <p>Requires incident.write permission to send connector tests.</p> : null}
        {status.isLoading ? (
          <LoadingState label="Loading notification routing…" />
        ) : status.isError ? (
          <ErrorState description="Could not load notification routing." />
        ) : (
          <div className={styles.routingStack}>
            {status.data?.configured && !status.data.dispatcher_running ? (
              <div className={styles.workflowBlocked} role="status">
                <strong>Nothing is sent right now</strong>
                <span>Connections are set up, but the part that sends is not running.</span>
              </div>
            ) : null}
            {!status.data?.configured ? (
              <p>
                None is set up. The server&apos;s operator can connect{' '}
                {(status.data?.supported_providers ?? []).map(providerLabel).join(', ')}.{' '}
                <Link to="/docs/api#oncall-setup">How to connect one</Link>
              </p>
            ) : null}
            {status.data?.configured ? (
              <>
                <Table
                  caption="Incident connectors"
                  columns={outboundColumns}
                  rows={status.data?.outbound ?? []}
                  rowKey={(c) => c.id}
                  empty={
                    <EmptyState
                      title="No incident connectors"
                      description="Configured connectors for this tenant appear here with redacted endpoints and credentials."
                    />
                  }
                />
                <Table
                  caption="Inbound status webhooks"
                  columns={inboundColumns}
                  rows={status.data?.inbound ?? []}
                  rowKey={(c) => c.id}
                  empty={
                    <EmptyState
                      title="No inbound status webhooks"
                      description="Inbound resolution sync credentials for this tenant appear here."
                    />
                  }
                />
              </>
            ) : null}
          </div>
        )}
      </CardBody>
    </Card>
  )
}
