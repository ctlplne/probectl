// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import styles from './security.module.css'
import { AttackDetectionCard } from './AttackDetection'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  Field,
  LoadingState,
  Modal,
  Select,
  Table,
  useToast,
  type BadgeTone,
  type Column,
} from '../components'
import { severityTone } from '../api/incidents'
import { safeHref } from '../lib/links'
import { daysUntil, findingLabel, useTLSPosture, type TLSPosture } from '../api/tls'
import {
  formatThreatConfidence,
  useDetections,
  useThreatIntelStatus,
  useThreatRules,
  type Detection,
  type OpenDataSourceStatus,
  type ThreatIntelFeedStatus,
  type ThreatRule,
} from '../api/threat'
import {
  useCreateRemediationProposal,
  useRemediations,
  type CreateProposalInput,
} from '../api/remediation'
import { useAuth } from '../auth/useAuth'
import { DateTime } from '../time/DateTime'
import { useDetectionMutes } from '../api/detectionMutes'
import { DetectionMutesCard, MuteDetectionDialog } from './DetectionMutes'
import { pivotHref } from './pivotContext'
import { isApiStatus } from '../api/client'
import { useI18n } from '../i18n/useI18n'

function detectionIncidentHref(detection: Detection): string {
  return pivotHref('/incidents', {
    incidentId: detection.incident_id,
    from: detection.observed_at,
    to: detection.observed_at,
    filters: detection.source ? { threat_source: detection.source } : {},
    returnTo: '/security',
  })
}

/** expiryBadge renders days-to-expiry with a tone that matches urgency. */
function expiryBadge(p: TLSPosture) {
  if (!p.leaf) return <Badge tone="neutral">no cert</Badge>
  const days = daysUntil(p.leaf.not_after)
  if (Number.isNaN(days)) return <Badge tone="neutral">unknown</Badge>
  if (days < 0) return <Badge tone="danger">expired {-days}d ago</Badge>
  if (days <= 14) return <Badge tone="danger">{days}d left</Badge>
  if (days <= 30) return <Badge tone="warning">{days}d left</Badge>
  return <Badge tone="success">{days}d left</Badge>
}

/** flagBadges renders a posture's finding flags (weakness/CT/intel). */
function flagBadges(p: TLSPosture) {
  const findings = p.findings ?? []
  if (findings.length === 0) return <Badge tone="success">clean</Badge>
  return (
    <>
      {findings.map((f, i) => (
        <Badge key={`${f.kind}-${i}`} tone={severityTone(f.severity)}>
          {findingLabel(f.kind)}
        </Badge>
      ))}
    </>
  )
}

/** PostureDetail shows one target's full posture + the trustctl handoff. The
 *  handoff payload is the S27 analyzer's, forwarded VERBATIM (never re-derived
 *  client-side — the 'watch out for'). */
function PostureDetail({ posture, onClose }: { posture: TLSPosture; onClose: () => void }) {
  const { push } = useToast()
  const { locale } = useI18n()
  const leaf = posture.leaf
  const handoffJSON = posture.handoff ? JSON.stringify(posture.handoff, null, 2) : ''

  const copyHandoff = () => {
    void navigator.clipboard
      ?.writeText(handoffJSON)
      .then(() => push({ tone: 'success', title: 'Handoff copied', message: posture.target }))
      .catch(() => push({ tone: 'danger', title: 'Copy failed', message: 'Clipboard unavailable' }))
  }

  return (
    <Modal open onClose={onClose} title={posture.target}>
      <dl className={styles.kv}>
        <dt>Severity</dt>
        <dd>
          <Badge tone={severityTone(posture.severity)}>{posture.severity}</Badge>
        </dd>
        <dt>Protocol</dt>
        <dd>
          {posture.state === 'observed'
            ? `TLS ${posture.tls_version} · ${posture.cipher || '—'}`
            : `${posture.state} · ${posture.visibility}`}
        </dd>
        <dt>Evidence</dt>
        <dd>
          {posture.source} / {posture.capture} · {posture.freshness} · {posture.confidence}%
        </dd>
        {leaf ? (
          <>
            <dt>Subject</dt>
            <dd>{leaf.subject}</dd>
            <dt>Issuer</dt>
            <dd>{leaf.issuer}</dd>
            {leaf.sans?.length ? (
              <>
                <dt>SANs</dt>
                <dd>{leaf.sans.join(', ')}</dd>
              </>
            ) : null}
            <dt>Validity</dt>
            <dd>
              <DateTime value={leaf.not_before} /> → <DateTime value={leaf.not_after} /> (
              {expiryBadge(posture)})
            </dd>
            <dt>Key</dt>
            <dd>
              {leaf.key_type} {leaf.key_bits} · {leaf.signature_algorithm}
              {leaf.self_signed ? ' · self-signed' : ''}
            </dd>
            <dt>Serial</dt>
            <dd>{leaf.serial_number}</dd>
          </>
        ) : null}
        <dt>Observed</dt>
        <dd>
          <DateTime value={posture.observed_at} /> via {posture.source}
        </dd>
      </dl>

      {(posture.findings ?? []).length > 0 ? (
        <>
          <h3>Findings</h3>
          <ul className={styles.findings}>
            {(posture.findings ?? []).map((f, i) => (
              <li key={`${f.kind}-${i}`}>
                <Badge tone={severityTone(f.severity)}>{findingLabel(f.kind)}</Badge>
                <span>
                  {f.message}
                  {f.source
                    ? ` (source: ${f.source}, confidence ${formatThreatConfidence(
                        f.confidence,
                        locale,
                      )})`
                    : ''}
                </span>
              </li>
            ))}
          </ul>
        </>
      ) : null}

      {posture.handoff ? (
        <>
          <h3>trustctl handoff</h3>
          <pre className={styles.handoff} aria-label="trustctl handoff payload">
            {handoffJSON}
          </pre>
          <div className={styles.actionsRow}>
            <Button variant="secondary" onClick={copyHandoff}>
              Copy handoff JSON
            </Button>
            {safeHref(posture.handoff.url) ? (
              <a href={safeHref(posture.handoff.url)} target="_blank" rel="noreferrer">
                Open in trustctl
              </a>
            ) : null}
          </div>
        </>
      ) : null}
    </Modal>
  )
}

/** DetectionDetail shows one detection's full provenance — honestly: a
 *  confidence-scored signal with the attributing feed, never a block, and
 *  feeds can list benign infrastructure (the 'watch out for'). */
function proposalFromDetection(d: Detection): CreateProposalInput {
  const confidence = ` confidence ${formatThreatConfidence(d.confidence, 'en')}`
  const indicator = d.indicator ? ` indicator ${d.indicator}` : ' no matched indicator recorded'
  const incident = d.incident_id ? ` Correlated incident ${d.incident_id}.` : ''
  // Path discovery stores a target IP as host:<ip>. The remediation dry-run
  // accepts graph node IDs, not bare detection entities. Other entity types
  // keep their original value and remain subject to the unknown-radius gate.
  const entity = d.entity.trim()
  const ipv4 =
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(entity) &&
    entity.split('.').every((part) => Number(part) <= 255)
  const ipv6 = entity.includes(':') && /^[0-9a-f:.]+$/i.test(entity)
  const topologyTarget = ipv4 || ipv6 ? `host:${entity}` : entity
  return {
    kind: 'open_ticket',
    title: `Investigate ${d.entity} ${d.kind} detection`,
    target: topologyTarget,
    ...(d.incident_id ? { incident_id: d.incident_id } : {}),
    rationale: [
      `Detection ${d.id} (${d.kind}, ${d.severity}${confidence}) observed entity ${d.entity};${indicator}.`,
      `Source ${d.source ?? 'unknown'}${d.category ? ` / ${d.category}` : ''}${d.license ? ` / license ${d.license}` : ''}.`,
      d.summary ?? d.title,
      incident,
      'This is a confidence-scored signal; file an advisory proposal for human review only. probectl must not block traffic or execute a change.',
    ]
      .filter(Boolean)
      .join(' '),
  }
}

function DetectionDetail({
  detection,
  canPropose,
  proposing,
  onPropose,
  onClose,
}: {
  detection: Detection
  canPropose: boolean
  proposing: boolean
  onPropose: (detection: Detection) => void
  onClose: () => void
}) {
  const { locale } = useI18n()
  return (
    <Modal open onClose={onClose} title={detection.entity}>
      <dl className={styles.kv}>
        <dt>Severity</dt>
        <dd>
          <Badge tone={severityTone(detection.severity)}>{detection.severity}</Badge>{' '}
          <Badge tone="neutral">
            confidence {formatThreatConfidence(detection.confidence, locale)}
          </Badge>
        </dd>
        <dt>Detection</dt>
        <dd>{detection.kind}</dd>
        {detection.indicator ? (
          <>
            <dt>Matched indicator</dt>
            <dd>{detection.indicator}</dd>
          </>
        ) : null}
        <dt>Provenance</dt>
        <dd>
          {detection.source ?? 'unknown'}
          {detection.category ? ` · ${detection.category}` : ''}
          {detection.license ? ` · license: ${detection.license}` : ''}
        </dd>
        {detection.summary ? (
          <>
            <dt>Summary</dt>
            <dd>{detection.summary}</dd>
          </>
        ) : null}
        <dt>Observed</dt>
        <dd>
          <DateTime value={detection.observed_at} />
        </dd>
      </dl>
      <p className={styles.notice}>
        A confidence-scored signal from {detection.source ?? 'a threat feed'} — feeds can list
        benign infrastructure, and probectl never blocks traffic. Verify before acting.
      </p>
      <div className={styles.actionsRow}>
        {canPropose ? (
          <Button variant="secondary" disabled={proposing} onClick={() => onPropose(detection)}>
            {proposing ? 'Proposing...' : 'Propose response'}
          </Button>
        ) : null}
        {detection.incident_id ? (
          <Link to={detectionIncidentHref(detection)}>Open incident timeline</Link>
        ) : (
          <span>No correlated incident</span>
        )}
      </div>
    </Modal>
  )
}

type DetSeverityFilter = 'all' | 'info' | 'warning' | 'critical'
const detectionSeverityRank: Record<Exclude<DetSeverityFilter, 'all'>, number> = {
  info: 1,
  warning: 2,
  critical: 3,
}

function healthTone(enabled: boolean, status: string): BadgeTone {
  if (!enabled || status === 'disabled') return 'neutral'
  if (status === 'ok') return 'success'
  if (status === 'degraded') return 'warning'
  return 'danger'
}

function cadenceLabel(seconds: number) {
  if (!seconds) return 'manual'
  if (seconds % 86_400 === 0) return `${seconds / 86_400}d`
  if (seconds % 3_600 === 0) return `${seconds / 3_600}h`
  if (seconds % 60 === 0) return `${seconds / 60}m`
  return `${seconds}s`
}

function aupLabel(source: OpenDataSourceStatus) {
  const commercial = source.aup.commercial_use || 'unknown'
  const license = source.aup.license || 'unpublished'
  return `${commercial} · ${license}`
}

function SourceStatusBadge({ source }: { source: OpenDataSourceStatus }) {
  return <Badge tone={healthTone(source.enabled, source.status)}>{source.status}</Badge>
}

function SourceLastSuccess({ value }: { value: string }) {
  return value ? <DateTime value={value} /> : <>never</>
}

function AUPCell({ source }: { source: OpenDataSourceStatus }) {
  const label = aupLabel(source)
  return safeHref(source.aup.url) ? (
    <a href={safeHref(source.aup.url)} target="_blank" rel="noreferrer">
      {label}
    </a>
  ) : (
    label
  )
}

function ThreatIntelStatusCard() {
  const status = useThreatIntelStatus()

  const feedColumns: Column<ThreatIntelFeedStatus>[] = [
    { key: 'name', header: 'List', render: (s) => s.name },
    { key: 'status', header: 'Status', render: (s) => <SourceStatusBadge source={s} /> },
    { key: 'count', header: 'Entries', numeric: true, render: (s) => s.ioc_count.toLocaleString() },
    { key: 'cadence', header: 'Every', render: (s) => cadenceLabel(s.cadence_seconds) },
    { key: 'aup', header: 'Terms', render: (s) => <AUPCell source={s} /> },
    {
      key: 'last_success',
      header: 'Last loaded',
      render: (s) => <SourceLastSuccess value={s.last_success} />,
    },
    { key: 'last_error', header: 'Problem', render: (s) => s.last_error || '—' },
  ]

  const sourceColumns: Column<OpenDataSourceStatus>[] = [
    { key: 'name', header: 'Source', render: (s) => s.name },
    { key: 'kind', header: 'Kind', render: (s) => s.kind },
    { key: 'status', header: 'Status', render: (s) => <SourceStatusBadge source={s} /> },
    { key: 'cadence', header: 'Every', render: (s) => cadenceLabel(s.cadence_seconds) },
    { key: 'aup', header: 'Terms', render: (s) => <AUPCell source={s} /> },
    {
      key: 'last_success',
      header: 'Last loaded',
      render: (s) => <SourceLastSuccess value={s.last_success} />,
    },
    { key: 'last_error', header: 'Problem', render: (s) => s.last_error || '—' },
  ]

  return (
    <Card>
      <CardHeader
        title="Public data and lists of known bad addresses"
        description={
          status.data && !status.data.threat_intel_enabled ? (
            <>
              The lists are off, so no address is compared with them.{' '}
              <Link to="/admin?section=data">Turn them on under Data &amp; retention</Link>
            </>
          ) : undefined
        }
        actions={
          status.data ? (
            <div className={styles.actionsRow}>
              <Badge tone={status.data.threat_intel_enabled ? 'success' : 'neutral'}>
                lists {status.data.threat_intel_enabled ? 'on' : 'off'}
              </Badge>
              <Badge tone={status.data.open_data_enabled ? 'success' : 'neutral'}>
                public data {status.data.open_data_enabled ? 'on' : 'off'}
              </Badge>
              <Badge tone="neutral">known bad: {status.data.ioc_count.toLocaleString()}</Badge>
            </div>
          ) : null
        }
      />
      <CardBody>
        {status.isLoading ? (
          <LoadingState label="Loading source status…" />
        ) : status.isError ? (
          <ErrorState description="Could not load source status." />
        ) : status.data ? (
          <div className={styles.sourceTables}>
            <Table
              caption="Threat-intel feed status"
              columns={feedColumns}
              rows={status.data.threat_intel_feeds}
              rowKey={(s) => s.name}
              empty={
                <EmptyState title="No feeds" description="No threat-intel feeds are declared." />
              }
            />
            {status.data.open_data_sources.length > 0 ? (
              <>
                <h2 className={styles.sectionTitle}>Public data</h2>
                <Table
                  caption="Open-data source status"
                  columns={sourceColumns}
                  rows={status.data.open_data_sources}
                  rowKey={(s) => s.name}
                  empty={
                    <EmptyState
                      title="No sources"
                      description="No open-data sources are registered."
                    />
                  }
                />
              </>
            ) : null}
          </div>
        ) : null}
      </CardBody>
    </Card>
  )
}

/** DetectionsCard is the IOC/NDR triage list (S-FE3; S42 detections land here). */
function DetectionsCard() {
  const detections = useDetections()
  const remediations = useRemediations()
  const createProposal = useCreateRemediationProposal()
  const { push } = useToast()
  const { locale } = useI18n()
  const [sevFilter, setSevFilter] = useState<DetSeverityFilter>('all')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [needle, setNeedle] = useState('')
  const [detailID, setDetailID] = useState<string | null>(null)
  const [muting, setMuting] = useState<Detection | null>(null)
  const canMute = useAuth().permissions.includes('alert.write')

  const items = useMemo(() => detections.data?.items ?? [], [detections.data])
  const sources = useMemo(
    () => Array.from(new Set(items.map((d) => d.source ?? 'unknown'))).sort(),
    [items],
  )

  const filtered = useMemo(() => {
    const q = needle.trim().toLowerCase()
    return items.filter(
      (d) =>
        (sevFilter === 'all' ||
          detectionSeverityRank[d.severity] >= detectionSeverityRank[sevFilter]) &&
        (sourceFilter === 'all' || (d.source ?? 'unknown') === sourceFilter) &&
        (!q || `${d.entity} ${d.indicator ?? ''} ${d.kind} ${d.title}`.toLowerCase().includes(q)),
    )
  }, [items, sevFilter, sourceFilter, needle])

  const detail = items.find((d) => d.id === detailID) ?? null
  // api-error-covered: mutes — the card below, "Muted detections", says when they cannot be read
  const mutes = useDetectionMutes()
  const mutedBy = (d: Detection) =>
    mutes.data?.items.find(
      (m) => (!m.kind || m.kind === d.kind) && (!m.target || m.target === d.entity),
    )
  const canPropose = Boolean(remediations.data)
  const remediationError = remediations.isError && !isApiStatus(remediations.error, 404)

  const proposeResponse = (d: Detection) => {
    createProposal.mutate(proposalFromDetection(d), {
      onSuccess: (p) =>
        push({ tone: 'success', title: 'Proposal created', message: `${p.id} is proposed` }),
      onError: (err) =>
        push({
          tone: 'danger',
          title: 'Proposal failed',
          message: err instanceof Error ? err.message : 'Could not create proposal',
        }),
    })
  }

  const columns: Column<Detection>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (d) => <Badge tone={severityTone(d.severity)}>{d.severity}</Badge>,
    },
    // What was detected, and which rule or list says so.
    {
      key: 'title',
      header: 'Detection',
      wrap: true,
      render: (d) => (
        <span className={styles.stacked}>
          {d.title}
          <small>{d.source ?? 'unknown'}</small>
        </span>
      ),
    },
    {
      key: 'entity',
      header: 'Where',
      wrap: true,
      render: (d) => (
        <span className={styles.stacked}>
          {d.entity}
          {d.indicator && d.indicator !== d.entity ? <small>matches {d.indicator}</small> : null}
        </span>
      ),
    },
    {
      key: 'confidence',
      header: 'Confidence',
      numeric: true,
      render: (d) => formatThreatConfidence(d.confidence, locale),
    },
    { key: 'when', header: 'Observed', render: (d) => <DateTime value={d.observed_at} /> },
    {
      key: 'incident',
      header: 'Incident',
      render: (d) => (d.incident_id ? <Link to={detectionIncidentHref(d)}>timeline</Link> : '—'),
    },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (d) => (
        <span className={styles.actionsRow}>
          {canPropose ? (
            <Button
              size="sm"
              variant="secondary"
              disabled={createProposal.isPending}
              onClick={() => proposeResponse(d)}
            >
              Propose response
            </Button>
          ) : null}
          {mutedBy(d) ? (
            <Badge tone="neutral">muted</Badge>
          ) : canMute ? (
            <Button
              size="sm"
              variant="ghost"
              aria-label={`Mute ${d.title}`}
              onClick={() => setMuting(d)}
            >
              Mute
            </Button>
          ) : null}
          <Button size="sm" variant="ghost" onClick={() => setDetailID(d.id)}>
            Details
          </Button>
        </span>
      ),
    },
  ]

  return (
    <Card>
      <CardHeader
        title={`Threat detections (${items.length})`}
        actions={
          <div className={styles.filters}>
            <Field
              label="Find"
              value={needle}
              onChange={(e) => setNeedle(e.target.value)}
              placeholder="entity, indicator…"
            />
            <Select
              label="Min severity"
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value as DetSeverityFilter)}
              options={[
                { value: 'all', label: 'All severities' },
                { value: 'critical', label: 'Critical' },
                { value: 'warning', label: 'Warning' },
                { value: 'info', label: 'Info' },
              ]}
            />
            <Select
              label="Source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              options={[
                { value: 'all', label: 'All sources' },
                ...sources.map((s) => ({ value: s, label: s })),
              ]}
            />
          </div>
        }
      />
      <CardBody>
        {remediationError ? (
          <ErrorState
            title="Remediation availability unknown"
            description="Could not determine whether guarded, human-approved proposals are available."
          />
        ) : null}
        {detections.isLoading ? (
          <LoadingState label="Loading detections…" />
        ) : detections.isError ? (
          <ErrorState description="Could not load threat detections." />
        ) : (
          <>
            {detections.data && !detections.data.detections_running ? (
              <p role="status" className={styles.notice}>
                <Badge tone="warning">detections off</Badge> The threat detection reader is not
                wired — enable the incident store plus IOC/NDR/TLS consumers to populate triage.
              </p>
            ) : null}
            <p className={styles.notice}>
              Each one is a signal, with how sure it is. Mute what you know to be harmless; probectl
              never blocks traffic. <Link to="/docs/api?filter=threat">API for detections</Link>
              {' · '}
              <Link to="/docs/api?filter=siem">API for sending them to a SIEM</Link>
            </p>
            <Table
              caption="Threat detections"
              columns={columns}
              rows={filtered}
              rowKey={(d) => d.id}
              empty={
                <EmptyState
                  title="No detections"
                  description="No observed entity matched a threat-intel indicator."
                />
              }
            />
          </>
        )}
      </CardBody>
      {detail ? (
        <DetectionDetail
          detection={detail}
          canPropose={canPropose}
          proposing={createProposal.isPending}
          onPropose={proposeResponse}
          onClose={() => setDetailID(null)}
        />
      ) : null}
      {muting ? <MuteDetectionDialog detection={muting} onClose={() => setMuting(null)} /> : null}
    </Card>
  )
}

type FlagFilter =
  'all' | 'flagged' | 'expiring' | 'expired' | 'weak' | 'self_signed' | 'ct' | 'intel'

function matchesFlag(p: TLSPosture, f: FlagFilter): boolean {
  const kinds = (p.findings ?? []).map((x) => x.kind)
  switch (f) {
    case 'all':
      return true
    case 'flagged':
      return kinds.length > 0
    case 'expiring':
      return kinds.includes('cert_expiring_soon')
    case 'expired':
      return kinds.includes('cert_expired')
    case 'weak':
      return kinds.some(
        (k) => k === 'weak_key' || k === 'weak_cipher' || k === 'deprecated_protocol',
      )
    case 'self_signed':
      return kinds.includes('cert_self_signed')
    case 'ct':
      return kinds.includes('ct_not_logged')
    case 'intel':
      return kinds.some((k) => k === 'malicious_cert' || k === 'malicious_ja3')
  }
}

/** SecurityPage is the security-plane surface: threat/IOC triage (S-FE3,
 *  fed by S28 + later S42) over the TLS/cert posture inventory, worklist, and
 *  trustctl handoff (S-FE2). */
function thresholdsLabel(t?: Record<string, number>): string {
  if (!t) return '—'
  return Object.entries(t)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join(' ')
}

/** DetectionRulesCard answers "which detectors are live, at which thresholds"
 *  — the merged defaults + overlay the engine actually loaded (DPR-075). */
function DetectionRulesCard() {
  const rules = useThreatRules()
  const columns: Column<ThreatRule>[] = [
    { key: 'id', header: 'Rule', render: (r) => `${r.id} @v${r.version}` },
    { key: 'kind', header: 'Kind', render: (r) => r.kind },
    {
      key: 'enabled',
      header: 'State',
      render: (r) => (
        <Badge tone={r.enabled ? 'success' : 'neutral'}>{r.enabled ? 'live' : 'off'}</Badge>
      ),
    },
    { key: 'severity', header: 'Severity', render: (r) => r.severity },
    {
      key: 'confidence',
      header: 'Base confidence',
      numeric: true,
      render: (r) => r.base_confidence,
    },
    { key: 'suppress', header: 'Suppress', render: (r) => r.suppress },
    { key: 'thresholds', header: 'Thresholds', render: (r) => thresholdsLabel(r.thresholds) },
  ]
  return (
    <Card>
      <CardHeader
        title="Detection rules"
        actions={
          rules.data ? (
            <div className={styles.actionsRow}>
              <Badge tone={rules.data.rules_running ? 'success' : 'neutral'}>
                NDR {rules.data.rules_running ? 'on' : 'off'}
              </Badge>
              <Badge tone="neutral">
                {rules.data.overlay_dir ? `overlay ${rules.data.overlay_dir}` : 'embedded defaults'}
              </Badge>
            </div>
          ) : null
        }
      />
      <CardBody>
        {rules.isLoading ? (
          <LoadingState label="Loading detection rules…" />
        ) : rules.isError ? (
          <ErrorState description="Could not load the detection rules." />
        ) : rules.data ? (
          <Table
            caption="Live NDR detection rules (defaults merged with the detection-as-code overlay)"
            columns={columns}
            rows={rules.data.rules ?? []}
            rowKey={(r) => r.id}
            empty={
              <EmptyState
                title="No detection rules"
                description="The NDR engine is off (PROBECTL_NDR_ENABLED=false) or no rule loaded."
              />
            }
          />
        ) : null}
      </CardBody>
    </Card>
  )
}

export function SecurityPage() {
  const posture = useTLSPosture()
  const [text, setText] = useState('')
  const [flag, setFlag] = useState<FlagFilter>('all')
  const [detail, setDetail] = useState<string | null>(null) // target

  const items = useMemo(() => posture.data?.items ?? [], [posture.data])

  const filtered = useMemo(() => {
    const needle = text.trim().toLowerCase()
    return items.filter((p) => {
      if (!matchesFlag(p, flag)) return false
      if (!needle) return true
      const hay = [p.target, p.leaf?.subject ?? '', p.leaf?.issuer ?? '', ...(p.leaf?.sans ?? [])]
        .join(' ')
        .toLowerCase()
      return hay.includes(needle)
    })
  }, [items, text, flag])

  // The expiring-soon worklist: certs within 30 days (or already expired),
  // soonest first — the renewal queue.
  const worklist = useMemo(
    () =>
      items
        .filter((p) => p.leaf && daysUntil(p.leaf.not_after) <= 30)
        .sort((a, b) => daysUntil(a.leaf!.not_after) - daysUntil(b.leaf!.not_after)),
    [items],
  )

  const detailPosture = items.find((p) => p.target === detail) ?? null

  const columns: Column<TLSPosture>[] = [
    { key: 'target', header: 'Target', render: (p) => p.target },
    { key: 'issuer', header: 'Issuer', render: (p) => p.leaf?.issuer ?? '—' },
    { key: 'expiry', header: 'Expiry', render: (p) => expiryBadge(p) },
    {
      key: 'key',
      header: 'Key',
      render: (p) => (p.leaf ? `${p.leaf.key_type} ${p.leaf.key_bits}` : '—'),
    },
    {
      key: 'proto',
      header: 'Protocol',
      render: (p) =>
        p.state === 'observed' ? `TLS ${p.tls_version}` : `${p.state} · ${p.visibility}`,
    },
    {
      key: 'evidence',
      header: 'Evidence',
      render: (p) => `${p.source} · ${p.freshness} · ${p.confidence}%`,
    },
    { key: 'flags', header: 'Flags', render: (p) => flagBadges(p) },
    {
      key: 'actions',
      header: <span className="sr-only">Actions</span>,
      align: 'end',
      render: (p) => (
        <Button size="sm" variant="ghost" onClick={() => setDetail(p.target)}>
          Details
        </Button>
      ),
    },
  ]

  return (
    <Page
      title="Security"
      subtitle="Threat triage and certificate posture from observed traffic — signals, never blocks."
    >
      <div className={styles.stack}>
        {/* What was found comes first; the lists and rules that find it are below. */}
        <AttackDetectionCard />
        <DetectionsCard />
        <DetectionMutesCard />
        <Card>
          <CardHeader title={`Expiring soon (${worklist.length})`} />
          <CardBody>
            {posture.isLoading ? (
              <LoadingState label="Loading posture…" />
            ) : (
              <Table
                caption="Expiring soon worklist"
                columns={columns}
                rows={worklist}
                rowKey={(p) => `wl-${p.target}`}
                empty={
                  <EmptyState
                    title="Nothing expiring"
                    description="No certificate expires within 30 days."
                  />
                }
              />
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Certificate inventory"
            actions={
              <div className={styles.filters}>
                <Field
                  label="Search"
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  placeholder="target, issuer, SAN…"
                />
                <Select
                  label="Flag"
                  value={flag}
                  onChange={(e) => setFlag(e.target.value as FlagFilter)}
                  options={[
                    { value: 'all', label: 'All certificates' },
                    { value: 'flagged', label: 'Flagged only' },
                    { value: 'expired', label: 'Expired' },
                    { value: 'expiring', label: 'Expiring soon' },
                    { value: 'weak', label: 'Weak key/cipher/protocol' },
                    { value: 'self_signed', label: 'Self-signed' },
                    { value: 'ct', label: 'CT anomalies' },
                    { value: 'intel', label: 'Threat-intel matches' },
                  ]}
                />
              </div>
            }
          />
          <CardBody>
            {posture.isLoading ? (
              <LoadingState label="Loading inventory…" />
            ) : posture.isError ? (
              <ErrorState description="Could not load the certificate inventory." />
            ) : (
              <>
                {posture.data && !posture.data.collector_running ? (
                  <p role="status" className={styles.notice}>
                    <Badge tone="warning">collector off</Badge> The TLS posture collector is not
                    wired — run HTTPS synthetic tests to populate the inventory.
                  </p>
                ) : null}
                <Table
                  caption="Certificate inventory"
                  columns={columns}
                  rows={filtered}
                  rowKey={(p) => p.target}
                  empty={
                    <EmptyState
                      title="No certificates observed"
                      description="HTTPS synthetic and eBPF TLS metadata feed this inventory automatically."
                    />
                  }
                />
              </>
            )}
          </CardBody>
        </Card>
        <ThreatIntelStatusCard />
        <DetectionRulesCard />
      </div>

      {detailPosture ? (
        <PostureDetail posture={detailPosture} onClose={() => setDetail(null)} />
      ) : null}
    </Page>
  )
}
