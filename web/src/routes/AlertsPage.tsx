// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from 'react'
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
import { isApiStatus } from '../api/client'
import {
  alertStateOf,
  useActiveAlerts,
  useAlertRules,
  useDeleteMaintenanceWindow,
  useMaintenanceWindows,
  useDeleteAlertRule,
  useOncallStatus,
  useSaveMaintenanceWindow,
  useSaveAlertRule,
  useAckAlert,
  useSilenceAlert,
  useTestOncallConnector,
  type ActiveAlert,
  type AlertRule,
  type AlertRuleInput,
  type AlertTrapMatch,
  type ChannelSpec,
  type ChannelType,
  type MaintenanceRecurrence,
  type MaintenanceWindow,
  type MaintenanceWindowInput,
  type OncallInboundWebhook,
  type OncallOutboundConnector,
} from '../api/alerts'
import { useNotificationChannels } from '../api/notificationChannels'
import type { AlertQuerySourceState } from '../api/sdk.gen'
import { useRuleSources } from '../api/trafficRules'
import { RowActionsMenu, type RowAction } from '../components/RowActionsMenu'
import { DateTime } from '../time/DateTime'
import { useI18n } from '../i18n/useI18n'
import { FilterBar, SavedViews } from './listControls'
import { filterValue, filtersForSave, setURLFilters } from './urlFilters'
import { CodeExportPanel } from './CodeExportPanel'
import { alertRuleAsCode, maintenanceWindowAsCode } from './codeExport'
import { useAuth } from '../auth/useAuth'
import { AlertTagFilterDialog } from './AlertTagFilterDialog'
import { AlertDependencyDialog } from './AlertDependencyDialog'
import { AlertQuerySourceDialog } from './AlertQuerySourceDialog'
import { AlertPathHealthSourceDialog } from './AlertPathHealthSourceDialog'
import { AlertSeasonalSourceDialog } from './AlertSeasonalSourceDialog'
import { AlertDetail } from './AlertDetail'
import {
  COMPARED,
  STATE_WORDS,
  alertSentence,
  askAboutAlert,
  fallsToZero,
  labelText,
  limitText,
  providerLabel,
  sourceCondition,
  stateTone,
  watchedThing,
} from './alertWords'
import { useTime } from '../time/useTime'
import { detectedTimeZone } from '../time/zone'
import { fromZonedInput, toZonedInput } from '../time/zonedInput'
import { ChannelPicker, NotificationChannelsCard } from './NotificationChannels'
import { TrafficRuleDialog } from './TrafficRuleDialog'
import { WatchChooser } from './WatchChooser'
import { WATCH_METRICS, presetFor, watchMetricLabel, type RulePreset } from './alertWatch'
import { useAgentNames } from './agentTests'
import { useTests } from '../api/tests'
import {
  savedQueryAlertMetric,
  pathHealthAlertMetric,
  seasonalFlowAlertMetric,
} from '../api/alerts'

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

/** A time as the field for it writes it in a zone, to the minute. */
const minuteIn = (zone: string, iso?: string) => (iso ? toZonedInput(iso, zone).slice(0, 16) : '')

function ruleCondition(r: AlertRule, source?: AlertQuerySourceState): string {
  if (r.metric === savedQueryAlertMetric)
    return source ? sourceCondition(source) : 'as its saved flow view says'
  if (r.metric === pathHealthAlertMetric) return 'climbing faster than the rule allows'
  if (r.type === 'trap') return trapCondition(r.trap)
  if (r.type === 'threshold')
    return `${COMPARED[r.comparison ?? 'gt']} ${limitText(r.metric, r.threshold ?? 0)}`
  if (r.has_seasonal_source) return 'outside its usual pattern for the time of day'
  if (r.metric === seasonalFlowAlertMetric) return 'choose a saved flow view to resume'
  return `more than ${r.sensitivity ?? 3} times its usual spread from normal`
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

/** RuleForm creates or edits one alert rule (server-validated; errors surface
 *  inline via toast). */
type RuleMatch = NonNullable<AlertRule['match']>

/** Words for what a rule is limited to: the names of its test and agent, not their IDs. */
function useMatchWords(matches: (RuleMatch | undefined)[]) {
  const { permissions } = useAuth()
  const limited = (label: string) => matches.some((match) => match?.[label])
  const allTests = useTests(limited('test_id') && permissions.includes('test.read')) // api-error-covered: allTests — the rule then says "one test"
  const agentNames = useAgentNames(limited('agent_id') && permissions.includes('agent.read'))
  return (match: RuleMatch = {}) =>
    Object.entries(match)
      .map(([label, value]) => {
        if (label === 'test_id')
          return allTests.data?.find((test) => test.id === value)?.name ?? 'one test'
        if (label === 'agent_id') return agentNames.get(value) ?? 'one agent'
        return label === 'device_name' ? value : `${label} ${value}`
      })
      .join(', ')
}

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

  // The form has no field for label matchers. It carries them through unchanged.
  const keptMatch =
    rule?.match && Object.keys(rule.match).length > 0 ? rule.match : (preset?.match ?? undefined)
  const matchWords = useMatchWords([keptMatch])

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
              // An edit keeps what it leaves out, so it says "both sides" with an empty one.
              ...(baselineSide || rule ? { comparison: baselineSide } : {}),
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
              {t('alerts.rule.only', { match: matchWords(keptMatch) })}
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
  // The zone of this page first, because the table shows the window in it.
  const { timeZone } = useTime()
  const zones = [...new Set([timeZone, detectedTimeZone(), 'UTC'])]
  const [name, setName] = useState(window?.name ?? '')
  const [startsAt, setStartsAt] = useState(minuteIn(timeZone, window?.starts_at))
  const [endsAt, setEndsAt] = useState(minuteIn(timeZone, window?.ends_at))
  const [timezone, setTimezone] = useState(timeZone)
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
      starts_at: fromZonedInput(startsAt, timezone),
      ends_at: fromZonedInput(endsAt, timezone),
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
            options={zones.map((zone) => ({ value: zone, label: zone }))}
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
      const haystack = [
        a.rule_name,
        a.metric,
        labelText(a.labels),
        a.reason,
        a.sentence,
        a.measured_by,
      ]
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
  const ack = useAckAlert()
  const acknowledge = (a: ActiveAlert) =>
    ack.mutate(
      { fingerprint: a.fingerprint },
      {
        onSuccess: () =>
          push({
            tone: 'success',
            title: 'You are on it',
            message: `${a.rule_name} sends no more reminders. Its end is told.`,
          }),
        onError: (e) =>
          isApiStatus(e, 404)
            ? push({ tone: 'success', title: 'It is over already', message: a.rule_name })
            : push({ tone: 'danger', title: 'That did not work', message: e.message }),
      },
    )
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

  // An alert that ends while one looks at it, or reaches for its menu, does not just vanish.
  const watched = useRef<{ tenant: string; alerts?: ActiveAlert[] }>({ tenant: tenant.id })
  useEffect(() => {
    const before = watched.current
    const now = active.data?.evaluator_running ? activeItems : undefined
    watched.current = { tenant: tenant.id, alerts: now }
    if (!now || before.tenant !== tenant.id) return
    const over = (before.alerts ?? []).filter(
      (was) => !now.some((a) => a.evaluation_fingerprint === was.evaluation_fingerprint),
    )
    if (over.length === 0) return
    push({
      tone: 'success',
      title: over.length === 1 ? 'An alert is over' : `${over.length} alerts are over`,
      message: [...new Set(over.map((a) => a.rule_name))].slice(0, 3).join(', '),
    })
  }, [active.data?.evaluator_running, activeItems, push, tenant.id])

  const canAsk = permissions.includes('ai.query')
  const askWhy = (a: ActiveAlert) => void navigate(askAboutAlert(a), { state: { ask: true } })

  const activeColumns: Column<ActiveAlert>[] = [
    {
      key: 'state',
      header: 'State',
      render: (a) => {
        const activeWindows = activeMaintenanceForAlert(a, maintenanceWindows)
        return (
          <span className={styles.badgeStack}>
            <Badge tone={stateTone(alertStateOf(a))}>{STATE_WORDS[alertStateOf(a)]}</Badge>
            {a.acked_by ? (
              <span className="text-caption text-muted-foreground">by {a.acked_by}</span>
            ) : null}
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
          {alertSentence(a)}
          {a.measured_by ? (
            <span className="block text-caption text-muted-foreground">
              measured by {a.measured_by}
            </span>
          ) : null}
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
                ...(canWrite && !a.acked_by
                  ? [{ label: 'Acknowledge', onSelect: () => acknowledge(a) }]
                  : []),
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

  const flowRules = (rules.data ?? []).filter((r) => r.metric === savedQueryAlertMetric)
  const sources = useRuleSources(flowRules) // api-error-covered: sources — a rule whose source is hidden from this person says that it follows a saved view
  const sourceOf = new Map(flowRules.map((r, index) => [r.id, sources[index]?.data]))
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
  // A rule without a channel of its own still opens an incident, and these channels hear of it.
  const hearOfItsIncident = (r: AlertRule) =>
    (channels.data?.items ?? [])
      .filter(
        (c) =>
          c.incidents === 'info' ||
          c.incidents === r.severity ||
          (c.incidents === 'warning' && r.severity === 'critical'),
      )
      .map((c) => c.name)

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
    // Only what a test measures says which test it came from.
    if (
      (r.has_tag_filter || r.metric.startsWith('probectl_probe_')) &&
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

  // A rule for one test, agent or device says so, or it reads as one for all of them.
  const matchWords = useMatchWords((rules.data ?? []).map((r) => r.match))
  const onlyFor = ({ match }: AlertRule) => matchWords(match)

  const ruleColumns: Column<AlertRule>[] = [
    { key: 'name', header: 'Name', render: (r) => <strong>{r.name}</strong> },
    {
      key: 'metric',
      header: 'Fires when',
      render: (r) => (
        <span title={r.metric}>
          {fallsToZero(r) ?? watchedThing(r.metric)}
          {fallsToZero(r) ? null : (
            <span className="block text-caption text-muted-foreground">
              {ruleCondition(r, sourceOf.get(r.id))}
            </span>
          )}
          {r.has_tag_filter ? (
            <span className="block text-caption text-muted-foreground">
              Only tests with certain tags
            </span>
          ) : null}
          {onlyFor(r) ? (
            <span className="block text-caption text-muted-foreground">Only {onlyFor(r)}</span>
          ) : null}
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
        const others = hearOfItsIncident(r)
        return names.length > 0 ? (
          names.join(', ')
        ) : others.length > 0 ? (
          <span>
            {others.join(', ')}{' '}
            <span className="block text-caption text-muted-foreground">through its incident</span>
          </span>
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
      header: 'Keeps quiet',
      render: (w) => maintenanceScope(w, rules.data ?? []),
    },
    {
      key: 'reason',
      header: 'Reason',
      render: (w) => (
        <span>
          {w.reason || 'none'}
          <span className="block text-caption text-muted-foreground">
            by {w.created_by || 'somebody'}
            {w.audit_ref ? (
              <code className="block wrap-anywhere">{w.audit_ref}</code>
            ) : (
              ', and kept only until the server restarts'
            )}
          </span>
        </span>
      ),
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
                    { value: 'silenced', label: 'Muted' },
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
        <AlertDetail alert={detailAlert} onClose={closeAlertDetail} returnTo={detailReturnTo} />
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
                Nothing opens tickets yet. To be paged or messaged, add a channel above: that needs
                nobody else. A ticketing tool (
                {(status.data?.supported_providers ?? []).map(providerLabel).join(', ')}) is
                connected on the server. <Link to="/docs/api#oncall-setup">How to connect one</Link>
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
