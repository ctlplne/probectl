// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  pathHealthAlertMetric,
  savedQueryAlertMetric,
  seasonalFlowAlertMetric,
  alertStateOf,
  useAckAlert,
  useAlertEvaluations,
  useAlertWorkflow,
  useOncallStatus,
  useSilenceAlert,
  type ActiveAlert,
  type AlertActionResponse,
  type AlertEvaluationExpectation,
  type AlertEvaluationReceipt,
  type AlertWorkflowOperation,
} from '../api/alerts'
import { severityTone, useIncidents, type Incident } from '../api/incidents'
import { useAuth } from '../auth/useAuth'
import { ButtonLink } from '../components/ButtonLink'
import {
  Badge,
  Button,
  ErrorState,
  Field,
  LoadingState,
  Modal,
  Select,
  useToast,
} from '../components'
import { formatDuration } from '../i18n/number'
import { trafficOfView } from './flowView'
import { rangeSince } from './incidentStory'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { AlertQueryGroupPanel } from './AlertQueryGroupPanel'
import {
  EVALUATION_WORDS,
  STATE_WORDS,
  alertSentence,
  askAboutAlert,
  evaluationTone,
  labelText,
  providerLabel,
  stateTone,
} from './alertWords'
import styles from './alerts.module.css'
import { pivotHref } from './pivotContext'

/** An evaluator looks at every rule twice a minute. After this long something is wrong with it. */
const NOT_LOOKED_AT_MS = 5 * 60_000

/** Finds the incident of an alert by what both are about, for a server that does not name it. */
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

/** One firing alert: what happened, what to do about it, and the evidence. Everything shown
 *  comes from the server's answer, never from the client's own state. */
export function AlertDetail({
  alert,
  onClose,
  returnTo,
}: {
  alert: ActiveAlert
  onClose: () => void
  returnTo: string
}) {
  const { push } = useToast()
  const { locale } = useI18n()
  const { permissions } = useAuth()
  const navigate = useNavigate()
  const canWrite = permissions.includes('alert.write')
  const silence = useSilenceAlert()
  const ack = useAckAlert()
  // api-error-covered: silence, ack — act() converts rejected mutateAsync
  // promises into an accessible danger toast shared by all alert actions.
  const incidents = useIncidents()
  const [minutes, setMinutes] = useState('60')
  const [note, setNote] = useState('')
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
  const workflow = useAlertWorkflow(alert.fingerprint, linkedIncidentID)
  const incidentHref = linkedIncidentID
    ? pivotHref('/incidents', {
        incidentId: linkedIncidentID,
        from: alert.since,
        to: alert.last_seen_at,
        filters: {},
        returnTo,
      })
    : undefined

  const trafficView = alert.labels?.query_view_id

  const operations = useMemo(() => {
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

  const act = (fn: () => Promise<unknown>, ok: string) => {
    void fn()
      .then(() => push({ tone: 'success', title: ok, message: alert.rule_name }))
      .catch((e) => push({ tone: 'danger', title: 'Action failed', message: (e as Error).message }))
  }
  const mute = (howLong: number, ok: string) =>
    act(
      () =>
        silence.mutateAsync({
          fingerprint: alert.fingerprint,
          minutes: howLong,
          ...(note.trim() ? { reason: note.trim() } : {}),
        }),
      ok,
    )
  const lookedAtAgo = Date.now() - Date.parse(alert.last_seen_at)

  return (
    <Modal open onClose={onClose} title={alert.rule_name}>
      <div className="flex flex-col gap-3 pb-4">
        <p className="text-title">{alertSentence(alert)}</p>
        {alert.first_check ? <p>What to check first: {alert.first_check}.</p> : null}
        {alert.metric === savedQueryAlertMetric ? <AlertQueryGroupPanel alert={alert} /> : null}
        <p className={styles.badgeStack}>
          <Badge tone={stateTone(state)}>{STATE_WORDS[state]}</Badge>
          <Badge tone={severityTone(alert.severity)}>{alert.severity}</Badge>
          <span>
            for {formatDuration((Date.now() - Date.parse(alert.since)) / 1000, locale)}, since{' '}
            <DateTime value={alert.since} />
            {alert.measured_by ? `, measured by ${alert.measured_by}` : ''}
          </span>
        </p>
        {alert.silenced_until ? (
          <p>
            Muted until <DateTime value={alert.silenced_until} />
          </p>
        ) : null}
        {alert.acked_by ? (
          <p>
            Acknowledged by {alert.acked_by} at <DateTime value={alert.acked_at} />
          </p>
        ) : null}
        {lookedAtAgo > NOT_LOOKED_AT_MS ? (
          <p className={styles.workflowBlocked} role="status">
            Nobody has looked at this for {formatDuration(lookedAtAgo / 1000, locale)}, so it may be
            over. The server checks its rules twice a minute; ask its operator why it does not.
          </p>
        ) : null}
        <p className={styles.actionsRow}>
          {incidentHref ? (
            <ButtonLink to={incidentHref} size="sm">
              Open the incident
            </ButtonLink>
          ) : null}
          {trafficView && permissions.includes('flow.read') ? (
            <ButtonLink
              to={trafficOfView(trafficView, rangeSince(alert.since), alert.rule_id)}
              size="sm"
            >
              See the traffic
            </ButtonLink>
          ) : null}
          {permissions.includes('ai.query') ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                void navigate(askAboutAlert({ ...alert, incident_id: linkedIncidentID }), {
                  state: { ask: true },
                })
              }
            >
              Ask why
            </Button>
          ) : null}
        </p>
      </div>

      {!canWrite ? <p>Requires alert.write permission to mute or acknowledge alerts.</p> : null}
      <div className={styles.actionsRow}>
        <Button
          variant="secondary"
          disabled={!canWrite || ack.isPending || !!alert.acked_by}
          onClick={() =>
            act(
              () =>
                ack.mutateAsync({
                  fingerprint: alert.fingerprint,
                  ...(note.trim() ? { reason: note.trim() } : {}),
                }),
              'Alert acknowledged',
            )
          }
        >
          {alert.acked_by ? 'Acknowledged' : 'Acknowledge'}
        </Button>
        <Select
          label="Mute for"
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
          onClick={() => mute(Number(minutes), 'Alert muted')}
        >
          Mute
        </Button>
        {alert.silenced_until ? (
          <Button
            variant="ghost"
            disabled={!canWrite || silence.isPending}
            onClick={() => mute(0, 'Alert unmuted')}
          >
            Unmute
          </Button>
        ) : null}
        <Field
          label="Note (optional)"
          value={note}
          onChange={(event) => setNote(event.target.value)}
          hint="Kept with what you do, in the audit log too."
        />
      </div>

      {incidents.isError ? (
        <ErrorState description="Could not load the incidents that this alert may belong to." />
      ) : null}

      <AlertHistory alert={alert} evaluations={evaluations} />
      <AlertHandling
        alert={alert}
        workflow={workflow}
        operations={operations}
        returnTo={returnTo}
      />

      <details className={styles.evaluations}>
        <summary>Technical details</summary>
        <dl className={styles.kv}>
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
          <dt>Last looked at</dt>
          <dd>
            <DateTime value={alert.last_seen_at} />
          </dd>
          <dt>Evaluation reference</dt>
          <dd>
            <code>engine:{alert.fingerprint}</code>
          </dd>
        </dl>
      </details>
    </Modal>
  )
}

/** The changes of state of this alert, each with its reason, and the numbers behind them. */
function AlertHistory({
  alert,
  evaluations,
}: {
  alert: ActiveAlert
  evaluations: ReturnType<typeof useAlertEvaluations>
}) {
  const { permissions } = useAuth()
  const canReadSelection = ['tags.read', 'test.read', 'metrics.read'].every((key) =>
    permissions.includes(key),
  )
  const selectionAccess = canReadSelection ? evaluations.data?.tag_selection_access : 'withheld'
  return (
    <section className={styles.evaluations} aria-label="Alert evaluation timeline">
      <h3>What happened</h3>
      {evaluations.isLoading ? (
        <LoadingState label="Loading what happened…" />
      ) : evaluations.isError ? (
        <ErrorState description="Could not load the history of this alert." />
      ) : !evaluations.data?.persistence_running ? (
        <p className={styles.workflowBlocked} role="status">
          There is no history: the server keeps none without its database. Alerts still fire.
        </p>
      ) : (
        <>
          <ol className={styles.evaluationTimeline} aria-label="Deterministic evaluation receipts">
            {stepsOf(evaluations.data.items).map(({ receipt, since, checks }) => (
              <li
                key={`${receipt.fingerprint}:${receipt.observed_at}:${receipt.state}`}
                className={styles.evaluationReceipt}
              >
                <div className={styles.receiptHeading}>
                  <Badge tone={evaluationTone(receipt.state)}>
                    {EVALUATION_WORDS[receipt.state]}
                  </Badge>
                  {checks > 1 ? (
                    <span>
                      <DateTime value={since} /> to <DateTime value={receipt.observed_at} />,{' '}
                      {checks} checks
                    </span>
                  ) : (
                    <DateTime value={receipt.observed_at} />
                  )}
                </div>
                <span>{receipt.reason}</span>
                <details>
                  <summary>What was measured then</summary>
                  <ReceiptNumbers
                    alert={alert}
                    receipt={receipt}
                    selection={selectionAccess === 'available'}
                  />
                </details>
              </li>
            ))}
          </ol>
          {evaluations.data.items.length === 0 ? (
            <p className={styles.muted}>
              Nothing has changed yet.
              {!evaluations.data.evaluator_running
                ? ' The rules of this tenant are not being checked.'
                : ''}
            </p>
          ) : null}
          <p className={styles.muted}>
            Only changes are kept: the last {evaluations.data.retention.max_per_series}, for{' '}
            {evaluations.data.retention.expires_days} days.
            {evaluations.data.truncated ? ' There are more than are shown here.' : ''}
            {selectionAccess === 'withheld'
              ? ' Which tests a rule picks by their tags is withheld from you.'
              : ''}
          </p>
        </>
      )}
    </section>
  )
}

/**
 * The steps of an alert, the oldest first. The checks that only learn what is usual are one step,
 * and the check after it fired, which finds it still firing, is none.
 */
function stepsOf(items: AlertEvaluationReceipt[]) {
  const steps: { receipt: AlertEvaluationReceipt; since: string; checks: number }[] = []
  for (const receipt of items) {
    const last = steps.at(-1)
    if (receipt.state === 'steady' && last?.receipt.state === 'firing') continue
    if (receipt.state === 'warming' && last?.receipt.state === 'warming') {
      last.receipt = receipt
      last.checks++
    } else steps.push({ receipt, since: receipt.observed_at, checks: 1 })
  }
  return steps
}

function ReceiptNumbers({
  alert,
  receipt,
  selection,
}: {
  alert: ActiveAlert
  receipt: AlertEvaluationReceipt
  selection: boolean
}) {
  return (
    <dl className={styles.evaluationFacts}>
      <dt>Observed</dt>
      <dd>
        {receipt.expectation.seasonal?.exact?.current ??
          receipt.observed_value?.toLocaleString() ??
          (alert.value_withheld && receipt.state !== 'no_data'
            ? 'Requires current flow source access'
            : 'no data')}
      </dd>
      <dt>Rule</dt>
      <dd>
        {alert.value_withheld && !receipt.expectation.seasonal && !receipt.warmup_required
          ? 'Requires current flow source access'
          : evaluationExpectation(receipt.expectation)}
      </dd>
      <dt>Bad checks in a row</dt>
      <dd>
        {receipt.breach_count} of {receipt.required_breaches}
      </dd>
      {selection && receipt.tag_selection ? (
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
          <dt>Learned from</dt>
          <dd>
            {receipt.warmup_samples ?? 0} of {receipt.warmup_required} samples
          </dd>
        </>
      ) : null}
    </dl>
  )
}

const OPERATION_WORDS: Record<AlertWorkflowOperation['action'], string> = {
  acknowledged: 'acknowledged',
  silenced: 'muted',
  unsilenced: 'unmuted',
}

/** What people and connected tools did about it. */
function AlertHandling({
  alert,
  workflow,
  operations,
  returnTo,
}: {
  alert: ActiveAlert
  workflow: ReturnType<typeof useAlertWorkflow>
  operations: AlertWorkflowOperation[]
  returnTo: string
}) {
  const oncall = useOncallStatus()
  const dependency = workflow.data?.dependency
  const deliveries = workflow.data?.deliveries ?? []
  return (
    <section className={styles.workflow} aria-label="Alert operator workflow">
      <h3>What was done</h3>
      {oncall.isError ? (
        <ErrorState description="Could not load whether a ticketing tool is connected." />
      ) : null}
      {workflow.isLoading ? (
        <LoadingState label="Loading what was done…" />
      ) : workflow.isError ? (
        <p className={styles.workflowBlocked} role="alert">
          What was done could not be loaded. The alert itself still works.
        </p>
      ) : (
        <>
          {!workflow.data?.persistence_running ? (
            <p className={styles.workflowBlocked} role="status">
              Nothing that is done here is kept without the server’s database.{' '}
              <Link to="/docs/api#alerting-setup">How to connect it</Link>
            </p>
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
            {operations.map((operation) => {
              const expired =
                operation.action === 'silenced' &&
                operation.expires_at &&
                Date.parse(operation.expires_at) <= Date.now() &&
                !alert.silenced_until
              return (
                <li key={operation.audit_ref}>
                  <div className={styles.receiptHeading}>
                    <Badge tone={expired ? 'neutral' : 'info'}>
                      {expired ? 'was muted, fires again' : OPERATION_WORDS[operation.action]}
                    </Badge>
                    <span>
                      by {operation.actor} at <DateTime value={operation.started_at} />
                      {operation.expires_at ? (
                        <>
                          , until <DateTime value={operation.expires_at} />
                        </>
                      ) : null}
                    </span>
                  </div>
                  <span>{operation.reason}</span>
                  <code>{operation.audit_ref}</code>
                </li>
              )
            })}
          </ol>
          <div aria-label="On-call and ticket receipts" role="group" className={styles.receipts}>
            {deliveries.map((delivery) => (
              <div key={delivery.receipt_ref} className={styles.receiptHeading}>
                <Badge tone={delivery.status === 'open' ? 'success' : 'neutral'}>
                  {delivery.status}
                </Badge>
                <span>
                  {providerLabel(delivery.connector)}: {delivery.external_ref || 'no reference'}
                </span>
                <code>{delivery.receipt_ref}</code>
              </div>
            ))}
          </div>
          {operations.length === 0 && deliveries.length === 0 ? (
            <p className={styles.muted}>Nothing yet.</p>
          ) : null}
          {deliveries.length === 0 &&
          !oncall.isError &&
          (!oncall.data?.configured || !workflow.data?.connector_running) ? (
            <p className={styles.muted}>
              No ticket was opened: no ticketing or paging tool is connected.{' '}
              <Link to="/docs/api#oncall-setup">How to connect one</Link>
            </p>
          ) : null}
        </>
      )}
    </section>
  )
}

const COMPARES: Record<string, string> = {
  gt: 'above',
  gte: 'at least',
  lt: 'below',
  lte: 'at most',
  eq: 'exactly',
  neq: 'other than',
}

function evaluationExpectation(expectation: AlertEvaluationExpectation): string {
  if (expectation.kind === 'threshold') {
    return `fires ${COMPARES[expectation.comparison ?? ''] ?? 'at'} ${expectation.threshold ?? 'an unknown limit'}`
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
    return `usually ${expectation.lower.toLocaleString()} – ${expectation.upper.toLocaleString()} (mean ${expectation.mean?.toLocaleString() ?? 'unavailable'}, σ ${expectation.stddev?.toLocaleString() ?? 'unavailable'})`
  }
  return 'still learning what is usual'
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
