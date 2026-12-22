// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { AdminQueryError } from './AdminQueryError'
import { useAuth } from '../../auth/useAuth'
import { lazy, Suspense, useEffect, useMemo, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AdminSectionNav } from './AdminSections'
import { adminSection } from './adminSectionList'
import sectionStyles from './AdminSections.module.css'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Column,
  DeviceCollectionOutcomesCard,
  EmptyState,
  ErrorState,
  Field,
  FlowIngestQualityCard,
  Icon,
  LoadingState,
  Modal,
  Select,
  StatusDot,
  Table,
} from '../../components'
import { Page } from '../RoutePage'
import {
  useAgents,
  useMintAgentEnrollToken,
  useRegisterCollector,
  fleetMetadata,
  flattenAgents,
  type Agent,
  type AgentEnrollToken,
  type AgentL7CapturePosture,
  type CollectorPlane,
  type CollectorRegistration,
  type DeviceCollectionProfile,
} from '../../api/agents'
import { useSecretsHealth, type SecretBackendHealth } from '../../api/secrets'
import { RemediationCard, KeysCard } from './AdminCards'
import { LifecycleCard, SupportCard, EditionsCard } from './LifecycleCards'
import { EgressAllowlistCard } from './EgressAllowlistCard'
import { AIConsentCard } from './AIConsentCard'
import { ProspectEngagementCard } from './ProspectEngagementCard'
import { IdentityCard } from './IdentityCard'
import { SamlCard } from './SamlCard'
import { EntityRegistryCard } from './EntityRegistryCard'
import { TenantTagsCard } from './TenantTagsCard'
import { InterfaceRolesCard } from './InterfaceRolesCard'
import { BGPRoutingBindingsCard } from './BGPRoutingBindingsCard'
import { TenantTagRulesCard } from './TenantTagRulesCard'
import { TenantTagAssignmentsCard } from './TenantTagAssignmentsCard'
import { TagSubjectResolutionCard } from './TagSubjectResolutionCard'
import { NetBoxTagPreviewCard } from './NetBoxTagPreviewCard'
import { NMSImportCard } from './NMSImportCard'
import { HierarchyCard } from './HierarchyCard'
import { OpenTelemetryCard } from './OpenTelemetryCard'
import { SIEMPostureCard } from './SIEMPostureCard'
import { RolloutCard } from './RolloutCard'

// DPR-038: the tenant's break-glass consent screen. Commercial UI source lives
// behind the ee/web seam; the card hides itself when /provider/v1 is 404.
const BreakGlassConsentCard = lazy(() =>
  import('@ee/provider/ConsentCard').then((module) => ({ default: module.ConsentCard })),
)
import { DateTime } from '../../time/DateTime'
import { formatDuration } from '../../i18n/number'
import { safeInternalTo } from '../../lib/links'
import { agentEnrollCommand, defaultControlPlaneURL } from '../enrollment'
import styles from '../pages.module.css'
import { FilterBar, SavedViews } from '../listControls'
import { filterValue, filtersForSave, setURLFilters } from '../urlFilters'
import { useI18n } from '../../i18n/useI18n'
import type { MessageKey } from '../../i18n/messages'
import { CodeExportPanel } from '../CodeExportPanel'
import { collectorRegistrationAsCode } from '../codeExport'
import { deviceCollectionProfile, deviceCollectionProfiles } from './deviceCollectionProfiles'

type TFn = (key: MessageKey, vars?: Record<string, string | number>) => string

function agentStatusLabel(status: Agent['status'], t: TFn) {
  if (status === 'online') return t('admin.filter.online')
  if (status === 'offline') return t('admin.filter.offline')
  return t('admin.filter.registered')
}

function readinessState(agent: Agent): NonNullable<Agent['readiness_state']> | 'unavailable' {
  return agent.readiness_state ?? 'unavailable'
}

function readinessLabel(agent: Agent, t: TFn) {
  const labels: Record<ReturnType<typeof readinessState>, MessageKey> = {
    ready: 'admin.fleet.health.ready',
    stale: 'admin.fleet.health.stale',
    never_connected: 'admin.fleet.health.neverConnected',
    unsupported_capability: 'admin.fleet.health.capabilityGap',
    version_skew: 'admin.fleet.health.versionSkew',
    identity_expired: 'admin.fleet.health.identityExpired',
    identity_renewal_overdue: 'admin.fleet.health.identityOverdue',
    unavailable: 'admin.fleet.health.unavailable',
  }
  return t(labels[readinessState(agent)])
}

function readinessTone(agent: Agent): 'success' | 'warning' | 'danger' | 'neutral' {
  const state = readinessState(agent)
  if (state === 'ready') return 'success'
  if (state === 'stale' || state === 'version_skew' || state === 'identity_renewal_overdue')
    return 'warning'
  if (
    state === 'never_connected' ||
    state === 'unsupported_capability' ||
    state === 'identity_expired'
  )
    return 'danger'
  return 'neutral'
}

function identityLabel(agent: Agent, t: TFn) {
  const labels: Record<NonNullable<Agent['identity_state']>, MessageKey> = {
    current: 'admin.fleet.identity.current',
    renewal_overdue: 'admin.fleet.identity.overdue',
    expired: 'admin.fleet.identity.expired',
    unknown: 'admin.fleet.identity.unknown',
  }
  return t(labels[agent.identity_state ?? 'unknown'])
}

function identityTone(agent: Agent): 'success' | 'warning' | 'danger' | 'neutral' {
  if (agent.identity_state === 'current') return 'success'
  if (agent.identity_state === 'renewal_overdue') return 'warning'
  if (agent.identity_state === 'expired') return 'danger'
  return 'neutral'
}

// G9: the agent's central test set against its tenant's current one.
function testSetBadge(
  agent: Agent,
  t: TFn,
): { tone: 'success' | 'warning' | 'neutral'; label: string } {
  const ts = agent.test_set
  if (!ts) return { tone: 'neutral', label: t('admin.fleet.tests.off') }
  if (ts.in_sync) return { tone: 'success', label: t('admin.fleet.tests.inSync') }
  if (ts.applied_version === 0) return { tone: 'neutral', label: t('admin.fleet.tests.none') }
  return { tone: 'warning', label: t('admin.fleet.tests.behind') }
}

function versionLabel(agent: Agent, t: TFn) {
  const labels: Record<NonNullable<Agent['version_state']> | 'unknown', MessageKey> = {
    current: 'admin.fleet.version.current',
    supported_skew: 'admin.fleet.version.supportedSkew',
    unsupported: 'admin.fleet.version.unsupported',
    unknown: 'admin.fleet.version.unknown',
  }
  return t(labels[agent.version_state ?? 'unknown'])
}

function heartbeatAge(agent: Agent, t: TFn, locale: string) {
  if (agent.heartbeat_state === 'never_seen') return t('admin.fleet.heartbeat.never')
  if (agent.heartbeat_age_seconds === undefined) return t('admin.fleet.heartbeat.unavailable')
  // DPR-186: "Heartbeat age: 104848s" is a number nobody converts in their head.
  return t('admin.fleet.heartbeat.age', {
    duration: formatDuration(agent.heartbeat_age_seconds, locale),
  })
}

function safeActionLabel(agent: Agent, t: TFn) {
  const labels: Record<NonNullable<Agent['next_safe_action']>['kind'], MessageKey> = {
    inspect_heartbeat: 'admin.fleet.action.inspectHeartbeat',
    // DPR-192: a bus collector has no heartbeat lane to inspect.
    inspect_collector_input: 'admin.fleet.action.inspectCollectorInput',
    review_capabilities: 'admin.fleet.action.reviewCapabilities',
    review_staged_rollout: 'admin.fleet.action.reviewRollout',
    verify_rollout_wave: 'admin.fleet.action.verifyWave',
    review_halted_rollout: 'admin.fleet.action.reviewHalted',
    reenroll_identity: 'admin.fleet.action.reenrollIdentity',
    inspect_identity: 'admin.fleet.action.inspectIdentity',
    inspect_evidence: 'admin.fleet.action.inspect',
  }
  return agent.next_safe_action
    ? t(labels[agent.next_safe_action.kind])
    : t('admin.fleet.action.inspect')
}

// D-43: what the agent says about its L7 capture — whether it captures, under
// which redaction mode, against which tenant floor, and for how many scoped
// workloads. The scope entries themselves stay in the API (and the audit
// receipt); the dialog shows the count.
function l7PostureLabel(agent: Agent, t: TFn) {
  const p = agent.l7_capture_posture
  if (!p) return t('admin.fleet.l7.none')
  const states: Record<AgentL7CapturePosture['state'], MessageKey> = {
    off: 'admin.fleet.l7.state.off',
    refused_consent: 'admin.fleet.l7.state.refusedConsent',
    refused_floor: 'admin.fleet.l7.state.refusedFloor',
    attach_failed: 'admin.fleet.l7.state.attachFailed',
    capturing: 'admin.fleet.l7.state.capturing',
    replaying: 'admin.fleet.l7.state.replaying',
  }
  return t('admin.fleet.l7.detail', {
    state: t(states[p.state]),
    mode: p.redaction_mode,
    effective: p.effective_mode || '—',
    floor: p.redaction_floor || t('admin.fleet.l7.noFloor'),
    scope: p.scope.length,
  })
}

function FleetActionDialog({
  agent,
  rolloutsAvailable,
  onClose,
}: {
  agent: Agent | null
  rolloutsAvailable: boolean
  onClose: () => void
}) {
  const { t } = useI18n()
  if (!agent) return null
  const action = agent.next_safe_action

  return (
    <Modal
      open
      onClose={onClose}
      title={t('admin.fleet.dialog.title', { agent: agent.name || agent.id })}
      footer={
        <Button variant="primary" onClick={onClose}>
          {t('admin.fleet.dialog.done')}
        </Button>
      }
    >
      <div className={styles.form}>
        <p className={styles.fleetSafety}>{t('admin.fleet.dialog.safety')}</p>
        <dl className={styles.fleetEvidence}>
          <div>
            <dt>{t('admin.fleet.dialog.health')}</dt>
            <dd>{readinessLabel(agent, t)}</dd>
          </div>
          <div>
            <dt>{t('admin.fleet.dialog.heartbeat')}</dt>
            <dd>{agent.heartbeat_reason || t('admin.fleet.evidenceUnavailable')}</dd>
          </div>
          <div>
            <dt>{t('admin.fleet.dialog.version')}</dt>
            <dd>{agent.version_reason || t('admin.fleet.evidenceUnavailable')}</dd>
          </div>
          <div>
            <dt>{t('admin.fleet.dialog.rollout')}</dt>
            <dd>
              {!rolloutsAvailable
                ? t('admin.fleet.rollout.unavailable')
                : agent.rollout_id
                  ? t('admin.fleet.rollout.detail', {
                      id: agent.rollout_id,
                      cohort: agent.rollout_cohort ?? '—',
                      state: agent.rollout_state ?? '—',
                      target: agent.rollout_target ?? '—',
                    })
                  : t('admin.fleet.rollout.none')}
            </dd>
          </div>
          <div>
            <dt>{t('admin.fleet.dialog.lastFailure')}</dt>
            <dd>{agent.last_failure || t('admin.fleet.failure.none')}</dd>
          </div>
          <div>
            <dt>{t('admin.fleet.dialog.l7Capture')}</dt>
            <dd>{l7PostureLabel(agent, t)}</dd>
          </div>
        </dl>
        <div>
          <strong>{safeActionLabel(agent, t)}</strong>
          <p className={styles.editionsLede}>
            {action?.reason || t('admin.fleet.action.inspectReason')}
          </p>
        </div>
        <p className={styles.editionsLede}>{t('admin.fleet.dialog.guardrails')}</p>
        <Link to={safeInternalTo(action?.href) || '/docs/api#rollouts'}>
          {t('admin.fleet.dialog.openRunbook')}
        </Link>
      </div>
    </Modal>
  )
}

// --- Admin & Settings: the agent fleet (live /v1/agents) + secret-backend
// health (S41, live /v1/secrets/health) ---

function AgentEnrollDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { permissions } = useAuth()
  const canEnroll = permissions.includes('agent.write')
  const { t } = useI18n()
  const mint = useMintAgentEnrollToken()
  const [name, setName] = useState('')
  const [agentID, setAgentID] = useState('')
  const [ttlMinutes, setTTLMinutes] = useState('60')
  const [server, setServer] = useState(defaultControlPlaneURL)
  const [created, setCreated] = useState<AgentEnrollToken | null>(null)

  // WEB-22: the join token is a one-time secret. Clear it whenever the dialog
  // closes so it never lingers in state/DOM and reopening shows a fresh mint
  // form rather than the stale token.
  useEffect(() => {
    if (!open) setCreated(null)
  }, [open])

  function submit(e: FormEvent) {
    e.preventDefault()
    if (!canEnroll) return
    const ttl = Number(ttlMinutes)
    const input = {
      ...(agentID.trim() ? { agent_id: agentID.trim() } : {}),
      ...(name.trim() ? { name: name.trim() } : {}),
      ...(Number.isFinite(ttl) && ttl > 0 ? { ttl_seconds: Math.round(ttl * 60) } : {}),
    }
    mint.mutate(input, { onSuccess: setCreated })
  }

  const command = created
    ? agentEnrollCommand(created, server.trim() || defaultControlPlaneURL())
    : ''
  const expires = created ? new Date(created.expires_at).toISOString() : ''

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={created ? t('admin.agentDialog.createdTitle') : t('admin.agentDialog.title')}
      footer={
        created ? (
          <span className={styles.actions}>
            <Button
              variant="secondary"
              onClick={() => void navigator.clipboard?.writeText(command)}
            >
              <Icon name="check" /> {t('admin.agentDialog.copyCommand')}
            </Button>
            <Button variant="primary" onClick={onClose}>
              {t('admin.agentDialog.done')}
            </Button>
          </span>
        ) : null
      }
    >
      {created ? (
        <div className={styles.form}>
          <p className={styles.editionsLede}>
            {t('admin.agentDialog.tokenExpires', {
              id: created.id,
              expires,
            })}
          </p>
          <Field label={t('admin.agentDialog.token')} value={created.token} readOnly />
          <Field label={t('admin.agentDialog.command')} value={command} readOnly />
          <p className={styles.editionsLede}>{t('enrollment.stdinHint')}</p>
          <p className={styles.editionsLede}>
            {created.server_cert_pin
              ? t('admin.agentDialog.pinHint')
              : t('admin.agentDialog.caHint')}
          </p>
        </div>
      ) : (
        <form
          className={styles.form}
          onSubmit={(e) => {
            void submit(e)
          }}
        >
          <Field
            label={t('admin.agentDialog.label')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="edge-probe-1"
            hint={t('admin.agentDialog.labelHint')}
          />
          <Field
            label={t('admin.agentDialog.pinnedID')}
            value={agentID}
            onChange={(e) => setAgentID(e.target.value)}
            placeholder={t('admin.agentDialog.pinnedPlaceholder')}
            hint={t('admin.agentDialog.pinnedHint')}
          />
          <Field
            label={t('admin.agentDialog.ttl')}
            type="number"
            min={1}
            value={ttlMinutes}
            onChange={(e) => setTTLMinutes(e.target.value)}
            hint={t('admin.agentDialog.ttlHint')}
          />
          <Field
            label={t('admin.agentDialog.controlURL')}
            value={server}
            onChange={(e) => setServer(e.target.value)}
            hint={t('admin.agentDialog.controlURLHint')}
          />
          {mint.isError ? (
            <p role="alert" className={styles.editionsLede}>
              {mint.error.message}
            </p>
          ) : null}
          <span className={styles.actions}>
            <Button type="submit" variant="primary" disabled={!canEnroll || mint.isPending}>
              <Icon name="admin" />{' '}
              {mint.isPending ? t('admin.agentDialog.minting') : t('admin.agentDialog.mint')}
            </Button>
            <Button type="button" variant="ghost" onClick={onClose}>
              {t('admin.cancel')}
            </Button>
          </span>
        </form>
      )}
    </Modal>
  )
}

const collectorPlanes: { value: CollectorPlane; labelKey: MessageKey }[] = [
  { value: 'bgp', labelKey: 'onboarding.producer.bgp.title' },
  { value: 'flow', labelKey: 'onboarding.producer.flow.title' },
  { value: 'device', labelKey: 'onboarding.producer.device.title' },
  { value: 'ebpf', labelKey: 'onboarding.producer.ebpf.title' },
  { value: 'endpoint', labelKey: 'onboarding.producer.endpoint.title' },
]

const collectorPlaneGuidance: Record<
  CollectorPlane,
  { prerequisitesKey: MessageKey; firstSignalKey: MessageKey }
> = {
  bgp: {
    prerequisitesKey: 'onboarding.producer.bgp.prerequisites',
    firstSignalKey: 'onboarding.producer.bgp.firstSignal',
  },
  flow: {
    prerequisitesKey: 'onboarding.producer.flow.prerequisites',
    firstSignalKey: 'onboarding.producer.flow.firstSignal',
  },
  device: {
    prerequisitesKey: 'onboarding.producer.device.prerequisites',
    firstSignalKey: 'onboarding.producer.device.firstSignal',
  },
  ebpf: {
    prerequisitesKey: 'onboarding.producer.ebpf.prerequisites',
    firstSignalKey: 'onboarding.producer.ebpf.firstSignal',
  },
  endpoint: {
    prerequisitesKey: 'onboarding.producer.endpoint.prerequisites',
    firstSignalKey: 'onboarding.producer.endpoint.firstSignal',
  },
}

function isCollectorPlane(value: string | null): value is CollectorPlane {
  return collectorPlanes.some((plane) => plane.value === value)
}

function formatKeyValues(values: Record<string, string>): string {
  return Object.entries(values)
    .map(([key, value]) => `${key}=${value}`)
    .join('\n')
}

function CollectorRegisterDialog({
  open,
  onClose,
  initialPlane,
}: {
  open: boolean
  onClose: () => void
  initialPlane?: CollectorPlane
}) {
  const { t } = useI18n()
  const mint = useMintAgentEnrollToken()
  const { permissions } = useAuth()
  const canEnroll = permissions.includes('agent.write')
  const register = useRegisterCollector()
  const [plane, setPlane] = useState<CollectorPlane>(initialPlane ?? 'flow')
  const [collectionProfile, setCollectionProfile] = useState<DeviceCollectionProfile>('standard')
  const [hostname, setHostname] = useState('')
  const [agentID, setAgentID] = useState('')
  const [registered, setRegistered] = useState<CollectorRegistration | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!open) return
    setPlane(initialPlane ?? 'flow')
    setCollectionProfile('standard')
    setRegistered(null)
    setError('')
  }, [initialPlane, open])

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!canEnroll) return
    setError('')
    setRegistered(null)
    try {
      const token = await mint.mutateAsync({
        ...(agentID.trim() ? { agent_id: agentID.trim() } : {}),
        ...(hostname.trim() ? { name: hostname.trim() } : {}),
        ttl_seconds: 300,
      })
      const out = await register.mutateAsync({
        token: token.token,
        plane,
        ...(hostname.trim() ? { hostname: hostname.trim() } : {}),
        ...(plane === 'device' ? { collection_profile: collectionProfile } : {}),
      })
      setRegistered(out)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('admin.collectorDialog.failed'))
    }
  }

  const envText = registered ? formatKeyValues(registered.config.env) : ''
  const labelPlaceholder =
    plane === 'bgp' ? 'rrc00' : plane === 'device' ? 'core-device-1' : 'edge-flow-1'
  const guidance = collectorPlaneGuidance[plane]
  const profilePreview = deviceCollectionProfile(collectionProfile)

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={
        registered ? t('admin.collectorDialog.registeredTitle') : t('admin.collectorDialog.title')
      }
      footer={
        registered ? (
          <span className={styles.actions}>
            <Button
              variant="secondary"
              onClick={() => void navigator.clipboard?.writeText(envText)}
            >
              <Icon name="check" /> {t('admin.collectorDialog.copyEnv')}
            </Button>
            <Button variant="primary" onClick={onClose}>
              {t('admin.agentDialog.done')}
            </Button>
          </span>
        ) : null
      }
    >
      {registered ? (
        <div className={styles.form}>
          <Field
            label={t('admin.collectorDialog.collectorID')}
            value={registered.agent_id}
            readOnly
          />
          <Field
            label={t('admin.collectorDialog.tenantID')}
            value={registered.tenant_id}
            readOnly
          />
          <Field label={t('admin.collectorDialog.plane')} value={registered.plane} readOnly />
          <p className={styles.editionsLede}>
            {t('admin.collectorDialog.capabilities', {
              capabilities: registered.capabilities.join(', '),
            })}
          </p>
          {registered.config.startup_command ? (
            <Field
              label={t('admin.collectorDialog.startupCommand')}
              value={registered.config.startup_command}
              readOnly
            />
          ) : null}
          <CodeExportPanel
            title={t('admin.collectorDialog.exportCode')}
            code={collectorRegistrationAsCode(registered)}
          />
          <p className={styles.editionsLede}>{t('admin.collectorDialog.environment')}</p>
          {Object.entries(registered.config.env).map(([key, value]) => (
            <Field key={key} label={key} value={`${key}=${value}`} readOnly />
          ))}
          <p className={styles.editionsLede}>{t('admin.collectorDialog.yaml')}</p>
          {Object.entries(registered.config.yaml).map(([key, value]) => (
            <Field
              key={key}
              label={t('admin.collectorDialog.yamlKey', { key })}
              value={`${key}: ${JSON.stringify(value)}`}
              readOnly
            />
          ))}
        </div>
      ) : (
        <form
          className={styles.form}
          onSubmit={(e) => {
            void submit(e)
          }}
        >
          <Select
            label={t('admin.collectorDialog.collectorPlane')}
            options={collectorPlanes.map((item) => ({
              value: item.value,
              label: t(item.labelKey),
            }))}
            value={plane}
            onChange={(e) => setPlane(e.target.value as CollectorPlane)}
          />
          <p className={styles.editionsLede}>
            {t('admin.collectorDialog.guidance', {
              prerequisites: t(guidance.prerequisitesKey),
              firstSignal: t(guidance.firstSignalKey),
            })}
          </p>
          {plane === 'device' ? (
            <>
              <Select
                label={t('admin.collectorDialog.deviceProfile')}
                options={deviceCollectionProfiles.map((profile) => ({
                  value: profile.value,
                  label: t(`admin.collectorDialog.deviceProfile.${profile.value}`),
                }))}
                value={collectionProfile}
                onChange={(event) =>
                  setCollectionProfile(event.target.value as DeviceCollectionProfile)
                }
              />
              <section aria-label={t('admin.collectorDialog.devicePreview')}>
                <p className={styles.editionsLede}>
                  {t(`admin.collectorDialog.deviceProfile.${collectionProfile}.description`)}
                </p>
                <dl>
                  <div>
                    <dt>{t('admin.collectorDialog.devicePreview.snmp')}</dt>
                    <dd>
                      {profilePreview.snmpInterval} · {profilePreview.snmpWalks.join(', ')}
                    </dd>
                  </div>
                  <div>
                    <dt>{t('admin.collectorDialog.devicePreview.gnmi')}</dt>
                    <dd>
                      {profilePreview.gnmiInterval} · {profilePreview.gnmiPaths.join(', ')}
                    </dd>
                  </div>
                </dl>
                <p className={styles.editionsLede}>
                  {t('admin.collectorDialog.devicePreview.safety')}
                </p>
              </section>
            </>
          ) : null}
          <Field
            label={t('admin.collectorDialog.label')}
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder={labelPlaceholder}
            hint={t('admin.collectorDialog.labelHint')}
          />
          <Field
            label={t('admin.collectorDialog.pinnedID')}
            value={agentID}
            onChange={(e) => setAgentID(e.target.value)}
            placeholder={t('admin.collectorDialog.pinnedPlaceholder')}
            hint={t('admin.collectorDialog.pinnedHint')}
          />
          {error ? (
            <p role="alert" className={styles.editionsLede}>
              {error}
            </p>
          ) : null}
          <span className={styles.actions}>
            <Button
              type="submit"
              variant="primary"
              disabled={!canEnroll || mint.isPending || register.isPending}
            >
              <Icon name="admin" />{' '}
              {mint.isPending || register.isPending
                ? t('admin.collectorDialog.registering')
                : t('admin.collectorDialog.register')}
            </Button>
            <Button type="button" variant="ghost" onClick={onClose}>
              {t('admin.cancel')}
            </Button>
          </span>
        </form>
      )}
    </Modal>
  )
}

/** SecretBackendsCard is the S41 surface: per-backend credential-resolution
 * health. No secret material ever reaches this card — the API serves counters
 * and redacted errors only. resolver_running=false renders as the honest
 * "not wired" empty state, never as a healthy zero. */
function SecretBackendsCard() {
  const { t } = useI18n()
  const { data, isPending, isError, error } = useSecretsHealth()

  const columns: Column<SecretBackendHealth>[] = [
    {
      key: 'scheme',
      header: t('admin.secrets.column.backend'),
      render: (b) => <code>{b.scheme}</code>,
    },
    {
      key: 'status',
      header: t('admin.secrets.column.status'),
      render: (b) =>
        !b.configured ? (
          <StatusDot tone="neutral" label={t('admin.secrets.status.notConfigured')} />
        ) : b.failures > 0 && (!b.last_ok || (b.last_error_at && b.last_error_at > b.last_ok)) ? (
          <StatusDot tone="danger" label={t('admin.secrets.status.failing')} />
        ) : (
          <StatusDot tone="success" label={t('admin.secrets.status.ok')} />
        ),
    },
    { key: 'resolves', header: t('admin.secrets.column.resolves'), render: (b) => b.resolves },
    { key: 'failures', header: t('admin.secrets.column.failures'), render: (b) => b.failures },
    {
      key: 'leases',
      header: t('admin.secrets.column.leases'),
      render: (b) => (b.cached_leases > 0 ? <Badge tone="info">{b.cached_leases}</Badge> : '0'),
    },
    {
      key: 'last',
      header: t('admin.secrets.column.lastError'),
      render: (b) => (b.last_error ? <code>{b.last_error}</code> : '—'),
    },
  ]

  return (
    <Card>
      <CardHeader title={t('admin.secrets.title')} description={t('admin.secrets.description')} />
      <CardBody>
        {isPending ? (
          <LoadingState label={t('admin.secrets.loading')} />
        ) : isError ? (
          <AdminQueryError error={error} description={t('admin.secrets.error')} />
        ) : !data?.resolver_running ? (
          <EmptyState
            icon="admin"
            title={t('admin.secrets.notWired.title')}
            description={t('admin.secrets.notWired.description')}
          />
        ) : (
          <Table
            caption={t('admin.secrets.table.caption')}
            columns={columns}
            rows={data.backends}
            rowKey={(b) => b.scheme}
            empty={
              <EmptyState
                icon="admin"
                title={t('admin.secrets.empty.title')}
                description={t('admin.secrets.empty.description')}
              />
            }
          />
        )}
      </CardBody>
    </Card>
  )
}

export function AdminPage() {
  const { tenant } = useAuth()
  // A new tenant can reuse the same IDs. End pending dialogs and receipts
  // before the next tenant's query data can reopen the old selection.
  return <TenantAdminPage key={tenant.id} />
}

function TenantAdminPage() {
  const { permissions } = useAuth()
  const canEnroll = permissions.includes('agent.write')
  const { t, locale } = useI18n()
  const { data, isPending, isError, fetchNextPage, hasNextPage, isFetchingNextPage } = useAgents()
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [collectorOpen, setCollectorOpen] = useState(false)
  const [selectedAgent, setSelectedAgent] = useState<Agent | null>(null)
  const [params, setParams] = useSearchParams()
  const section = adminSection(params.get('section'))
  const collectorPlaneParam = params.get('register_collector')
  const deepLinkedCollectorPlane = isCollectorPlane(collectorPlaneParam)
    ? collectorPlaneParam
    : undefined
  const defaults = {
    agent_q: '',
    agent_status: 'all',
    agent_capability: 'all',
    agent_health: 'all',
  }
  const q = filterValue(params, 'agent_q')
  const status = filterValue(params, 'agent_status', 'all')
  const capability = filterValue(params, 'agent_capability', 'all')
  const health = filterValue(params, 'agent_health', 'all')
  const setFilter = (patch: Record<string, string>) =>
    setURLFilters(params, setParams, defaults, patch)

  useEffect(() => {
    if (canEnroll && deepLinkedCollectorPlane) setCollectorOpen(true)
  }, [canEnroll, deepLinkedCollectorPlane])

  function closeCollectorDialog() {
    setCollectorOpen(false)
    if (!params.has('register_collector')) return
    const next = new URLSearchParams(params)
    next.delete('register_collector')
    setParams(next, { replace: true })
  }
  // UX-004: flatten the cursor-paged result into the rows fetched so far.
  const agents = flattenAgents(data?.pages)
  const fleet = fleetMetadata(data?.pages)
  const capabilities = useMemo(
    () => Array.from(new Set(agents.flatMap((a) => a.capabilities))).sort(),
    [agents],
  )
  const filteredAgents = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return agents.filter((agent) => {
      const haystack = [
        agent.name,
        agent.hostname,
        agent.agent_version,
        agent.status,
        agent.heartbeat_state,
        agent.heartbeat_reason,
        agent.version_state,
        agent.version_reason,
        agent.identity_state,
        agent.identity_reason,
        agent.readiness_state,
        agent.readiness_reason,
        agent.rollout_cohort,
        agent.rollout_state,
        agent.rollout_target,
        agent.last_failure,
        ...agent.capabilities,
      ]
        .join(' ')
        .toLowerCase()
      return (
        (!needle || haystack.includes(needle)) &&
        (status === 'all' || agent.status === status) &&
        (capability === 'all' || agent.capabilities.includes(capability)) &&
        (health === 'all' ||
          (health === 'needs_action'
            ? readinessState(agent) !== 'ready'
            : readinessState(agent) === health))
      )
    })
  }, [agents, capability, health, q, status])

  const columns: Column<Agent>[] = [
    {
      key: 'agent',
      header: t('admin.column.agent'),
      render: (a) => (
        <span className={styles.fleetCell}>
          <strong>{a.name}</strong>
          <code>{a.hostname || '—'}</code>
        </span>
      ),
    },
    {
      key: 'health',
      header: t('admin.fleet.column.health'),
      render: (a) => (
        <span className={styles.fleetCell}>
          <StatusDot tone={readinessTone(a)} label={readinessLabel(a, t)} />
          <span>{heartbeatAge(a, t, locale)}</span>
          <small>{agentStatusLabel(a.status, t)}</small>
          <small>{a.readiness_reason || t('admin.fleet.evidenceUnavailable')}</small>
        </span>
      ),
    },
    {
      key: 'version',
      header: t('admin.column.version'),
      render: (a) => (
        <span className={styles.fleetCell}>
          <code>{a.agent_version || '—'}</code>
          <Badge
            tone={
              a.version_state === 'current'
                ? 'success'
                : a.version_state === 'unsupported'
                  ? 'danger'
                  : a.version_state === 'supported_skew'
                    ? 'warning'
                    : 'neutral'
            }
          >
            {versionLabel(a, t)}
          </Badge>
          {fleet.controlVersion ? (
            <small>{t('admin.fleet.controlVersion', { version: fleet.controlVersion })}</small>
          ) : null}
        </span>
      ),
    },
    {
      key: 'identity',
      header: t('admin.fleet.column.identity'),
      render: (a) => (
        <span className={styles.fleetCell}>
          <Badge tone={identityTone(a)}>{identityLabel(a, t)}</Badge>
          {a.identity_expires_at ? (
            <small>
              {t('admin.fleet.identity.expires')} <DateTime value={a.identity_expires_at} />
            </small>
          ) : null}
          <small>{a.identity_reason || t('admin.fleet.evidenceUnavailable')}</small>
        </span>
      ),
    },
    {
      key: 'tests',
      header: t('admin.fleet.column.tests'),
      render: (a) => {
        const badge = testSetBadge(a, t)
        return (
          <span className={styles.fleetCell}>
            <Badge tone={badge.tone}>{badge.label}</Badge>
            {a.test_set ? (
              <small>
                {a.test_set.applied_version === 0
                  ? t('admin.fleet.tests.noneReason')
                  : t('admin.fleet.tests.version', {
                      applied: a.test_set.applied_version,
                      current: a.test_set.current_version,
                    })}
              </small>
            ) : null}
          </span>
        )
      },
    },
    {
      key: 'caps',
      header: t('admin.column.capabilities'),
      render: (a) => (
        <span className={styles.fleetBadges}>
          {a.capabilities.length ? (
            a.capabilities.map((cap) => <Badge key={cap}>{cap}</Badge>)
          ) : (
            <Badge tone="danger">{t('admin.fleet.capabilities.none')}</Badge>
          )}
        </span>
      ),
    },
    {
      key: 'rollout',
      header: t('admin.fleet.column.rollout'),
      render: (a) => (
        <span className={styles.fleetCell}>
          {!fleet.rolloutsAvailable ? (
            <StatusDot tone="neutral" label={t('admin.fleet.rollout.unavailable')} />
          ) : a.rollout_id ? (
            <>
              <Badge tone={a.rollout_halted ? 'danger' : 'info'}>
                {a.rollout_cohort} · {a.rollout_state}
              </Badge>
              <small>{t('admin.fleet.rollout.target', { target: a.rollout_target ?? '—' })}</small>
            </>
          ) : (
            <span>{t('admin.fleet.rollout.none')}</span>
          )}
        </span>
      ),
    },
    {
      key: 'failure',
      header: t('admin.fleet.column.lastFailure'),
      render: (a) => a.last_failure || t('admin.fleet.failure.none'),
    },
    {
      key: 'action',
      header: t('admin.fleet.column.safeAction'),
      render: (a) => (
        <Button size="sm" variant="secondary" onClick={() => setSelectedAgent(a)}>
          {safeActionLabel(a, t)}
        </Button>
      ),
    },
  ]

  return (
    <Page title={t('admin.page.title')} subtitle={t(`admin.page.subtitle.${section}`)}>
      <div className={sectionStyles.layout}>
        <AdminSectionNav current={section} />
        <div className={sectionStyles.content}>
          {!canEnroll && deepLinkedCollectorPlane ? (
            <p role="status">Collector registration requires agent.write permission.</p>
          ) : null}
          {section === 'fleet' ? (
            <Card>
              <CardHeader
                title={t('admin.agents.title')}
                description={t('admin.agents.description')}
                actions={
                  <span className={styles.actions}>
                    <Button
                      variant="secondary"
                      disabled={!canEnroll}
                      title={!canEnroll ? 'Requires agent.write permission' : undefined}
                      onClick={() => setCollectorOpen(true)}
                    >
                      <Icon name="admin" /> {t('admin.action.registerCollector')}
                    </Button>
                    <Button
                      variant="primary"
                      disabled={!canEnroll}
                      title={!canEnroll ? 'Requires agent.write permission' : undefined}
                      onClick={() => setEnrollOpen(true)}
                    >
                      <Icon name="admin" /> {t('admin.action.enrollAgent')}
                    </Button>
                  </span>
                }
              />
              <CardBody>
                {!fleet.rolloutsAvailable && !isPending ? (
                  <p role="status" className={styles.fleetNotice}>
                    {t('admin.fleet.rollout.unavailableNotice')}
                  </p>
                ) : null}
                <FilterBar>
                  <Field
                    label={t('admin.filter.find')}
                    value={q}
                    onChange={(e) => setFilter({ agent_q: e.target.value })}
                    placeholder={t('admin.filter.placeholder')}
                  />
                  <Select
                    label={t('admin.filter.status')}
                    value={status}
                    onChange={(e) => setFilter({ agent_status: e.target.value })}
                    options={[
                      { value: 'all', label: t('admin.filter.allStatuses') },
                      { value: 'online', label: t('admin.filter.online') },
                      { value: 'offline', label: t('admin.filter.offline') },
                      { value: 'registered', label: t('admin.filter.registered') },
                    ]}
                  />
                  <Select
                    label={t('admin.fleet.filter.health')}
                    value={health}
                    onChange={(e) => setFilter({ agent_health: e.target.value })}
                    options={[
                      { value: 'all', label: t('admin.fleet.filter.allHealth') },
                      { value: 'needs_action', label: t('admin.fleet.filter.needsAction') },
                      { value: 'ready', label: t('admin.fleet.health.ready') },
                      { value: 'stale', label: t('admin.fleet.health.stale') },
                      { value: 'version_skew', label: t('admin.fleet.health.versionSkew') },
                      { value: 'never_connected', label: t('admin.fleet.health.neverConnected') },
                      {
                        value: 'unsupported_capability',
                        label: t('admin.fleet.health.capabilityGap'),
                      },
                    ]}
                  />
                  <Select
                    label={t('admin.filter.capability')}
                    value={capability}
                    onChange={(e) => setFilter({ agent_capability: e.target.value })}
                    options={[
                      { value: 'all', label: t('admin.filter.allCapabilities') },
                      ...capabilities.map((c) => ({ value: c, label: c })),
                    ]}
                  />
                  <SavedViews
                    surface="agents"
                    filters={filtersForSave(params, defaults)}
                    onApply={(filters) =>
                      setURLFilters(params, setParams, defaults, {
                        agent_q: filters.agent_q ?? '',
                        agent_status: filters.agent_status ?? 'all',
                        agent_capability: filters.agent_capability ?? 'all',
                        agent_health: filters.agent_health ?? 'all',
                      })
                    }
                    placeholder={t('admin.saved.placeholder')}
                  />
                </FilterBar>
                {isPending ? (
                  <LoadingState label={t('admin.loadingAgents')} />
                ) : isError ? (
                  <ErrorState description={t('admin.errorAgents')} />
                ) : (
                  <>
                    <Table
                      caption={t('admin.table.registeredAgents')}
                      columns={columns}
                      rows={filteredAgents}
                      rowKey={(a) => a.id}
                      empty={
                        <EmptyState
                          icon="admin"
                          title={t('admin.empty.agents.title')}
                          description={t('admin.empty.agents.description')}
                        />
                      }
                    />
                    {hasNextPage && (
                      <button
                        type="button"
                        onClick={() => {
                          void fetchNextPage()
                        }}
                        disabled={isFetchingNextPage}
                      >
                        {isFetchingNextPage ? t('admin.loadMore.loading') : t('admin.loadMore')}
                      </button>
                    )}
                  </>
                )}
              </CardBody>
            </Card>
          ) : null}
          <AgentEnrollDialog open={enrollOpen} onClose={() => setEnrollOpen(false)} />
          <FleetActionDialog
            agent={selectedAgent}
            rolloutsAvailable={fleet.rolloutsAvailable}
            onClose={() => setSelectedAgent(null)}
          />
          <CollectorRegisterDialog
            open={collectorOpen}
            onClose={closeCollectorDialog}
            initialPlane={deepLinkedCollectorPlane}
          />
          {section === 'fleet' ? (
            <>
              <RolloutCard available={isPending ? undefined : fleet.rolloutsAvailable} />
              <FlowIngestQualityCard />
              <DeviceCollectionOutcomesCard />
              <OpenTelemetryCard />
            </>
          ) : null}
          {section === 'identity' ? (
            <>
              <IdentityCard />
              <SamlCard />
              <KeysCard />
              <SecretBackendsCard />
              <Suspense fallback={null}>
                <BreakGlassConsentCard />
              </Suspense>
            </>
          ) : null}
          {section === 'inventory' ? (
            <>
              <EntityRegistryCard />
              <InterfaceRolesCard />
              <BGPRoutingBindingsCard />
              <HierarchyCard />
              <NMSImportCard />
            </>
          ) : null}
          {section === 'tags' ? (
            <>
              <TenantTagsCard />
              <TenantTagRulesCard />
              <TenantTagAssignmentsCard />
              <TagSubjectResolutionCard />
              <NetBoxTagPreviewCard />
            </>
          ) : null}
          {section === 'data' ? (
            <>
              <LifecycleCard />
              <AIConsentCard />
              <SIEMPostureCard />
            </>
          ) : null}
          {section === 'operations' ? (
            <>
              <EgressAllowlistCard />
              <RemediationCard />
              <SupportCard />
              <ProspectEngagementCard />
            </>
          ) : null}
          {section === 'editions' ? <EditionsCard /> : null}
        </div>
      </div>
    </Page>
  )
}
