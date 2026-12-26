// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router-dom'
import styles from './incidentRoom.module.css'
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
  StatusDot,
  Table,
  useToast,
  type Column,
} from '../components'
import {
  severityTone,
  useCreateIncidentShare,
  useRevokeIncidentShare,
  useCreateIncidentCorrelationOverride,
  useExportIncidentEvidence,
  useIncident,
  useIncidentChanges,
  useResolveIncident,
  useTakeIncident,
  useReopenIncident,
  useReverseIncidentCorrelationOverride,
  type ChangeCandidate,
  type Incident,
  type IncidentCorrelationOverride,
  type IncidentShareArtifact,
  type Signal,
} from '../api/incidents'
import { useCreateRemediationProposal, useRemediations } from '../api/remediation'
import {
  incidentTarget,
  proposalFromAnswer,
  proposalFromIncident,
  questionForIncident,
} from '../remediation/proposalContext'
import { DateTime } from '../time/DateTime'
import { RoutingChangeMetadata } from './RoutingChangeMetadata'
import { IncidentDDoSReceipt } from './IncidentDDoSReceipt'
import { IncidentFieldReceipt } from './IncidentFieldReceipt'
import { IncidentClock, type IncidentClockItem, type IncidentClockLane } from '../viz/IncidentClock'
import { usePageTitle } from '../lib/pageTitle'
import { useI18n } from '../i18n/useI18n'
import { formatDuration } from '../i18n/number'
import type { MessageKey } from '../i18n/messages'
import { pivotHref, replacePivotContext, type PivotContext } from './pivotContext'
import { ExplainView } from './ExplainView'
import type { Answer, Evidence } from '../api/ai'
import { appPath } from '../lib/links'
import { isApiStatus } from '../api/client'
import { useAgentNames } from './agentTests'
import { useTrafficSubject } from './trafficSubject'
import { useAuth } from '../auth/useAuth'
import { canRunInstantTest } from '../api/instantTests'
import { InstantTestRunDialog } from './InstantTestRunDialog'
import { InvestigationJournal } from './InvestigationJournal'
import { IncidentImpactCard } from './IncidentImpactCard'
import { IncidentCarrierCard } from './IncidentCarrierCard'
import { IncidentReportCard } from './IncidentReportCard'
import { IncidentDraftCard } from './IncidentDraftCard'
import { IncidentStory } from './IncidentStoryCard'
import { IncidentVerdictCard } from './IncidentVerdictCard'
import { EntityCurrentPivot } from './EntityCurrentPivot'
import { observedIPs } from './entityObservedIPs'
import { isEnd, readableTarget } from './incidentStory'

interface PlaneGroup {
  id: string
  labelKey: MessageKey
  aliases: ReadonlySet<string>
}

const PLANE_GROUPS: PlaneGroup[] = [
  {
    id: 'synthetic',
    labelKey: 'incidents.room.plane.synthetic',
    aliases: new Set(['network', 'synthetic', 'path', 'canary']),
  },
  {
    id: 'routing',
    labelKey: 'incidents.room.plane.routing',
    aliases: new Set(['bgp', 'routing']),
  },
  {
    id: 'flow',
    labelKey: 'incidents.room.plane.flow',
    aliases: new Set(['flow']),
  },
  {
    id: 'device',
    labelKey: 'incidents.room.plane.device',
    aliases: new Set(['device', 'telemetry', 'snmp', 'syslog']),
  },
  {
    id: 'host',
    labelKey: 'incidents.room.plane.host',
    aliases: new Set(['ebpf', 'endpoint', 'host', 'l7']),
  },
]

interface SignalRow {
  id: string
  index: number
  signal: Signal
}

const planeGroup = (plane: string) =>
  PLANE_GROUPS.find((group) => group.aliases.has(plane.toLowerCase()))

const planeGroupID = (plane: string): string => planeGroup(plane)?.id ?? 'other'

function signalID(incidentID: string, index: number, signal: Signal): string {
  // This is the same source row id emitted by incidentEntitiesSource for AI
  // evidence, so one X3 selection coordinates the timeline and citations. It
  // names the stored signal, so a citation still selects the same signal when
  // the timeline is read in another order; the position is only for a signal
  // with no stored id.
  return `${incidentID}:${signal.id || index}`
}

function sourceIDForSelection(context: PivotContext): string | undefined {
  if (context.selection?.kind !== 'evidence') return undefined
  return context.selection.id
}

const INTERNAL_NAME = /^(query|path-error):/
const AGENT_ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i

/** What the incident is about, by names that people know. An agent goes by its name, and the
 * name that a rule has inside the server stays out. */
function entityValues(incident: Incident, agentName: (id: string) => string | undefined): string[] {
  const values = new Set<string>()
  const add = (value: string | undefined) => {
    const given = value?.trim().replace(/^agent:/, '') ?? ''
    const clean = AGENT_ID.test(given) ? agentName(given) : given
    if (clean && !INTERNAL_NAME.test(clean)) values.add(clean)
  }
  add(incident.target)
  add(incident.prefix)
  for (const signal of incident.signals ?? []) {
    add(signal.target)
    add(signal.prefix)
    for (const key of ['service', 'device', 'node', 'host']) {
      add(signal.attributes?.[key])
    }
  }
  return Array.from(values)
}

export function IncidentRoom({
  incidentId,
  pivotContext,
  incidentSnapshot,
  sharedAnswer,
  sharedArtifactID,
  sharedExpiresAt,
}: {
  incidentId: string
  pivotContext: PivotContext
  incidentSnapshot?: Incident
  sharedAnswer?: Answer
  sharedArtifactID?: string
  sharedExpiresAt?: string
}) {
  const { t } = useI18n()
  const { permissions, tenant, user } = useAuth()
  const [showInstant, setShowInstant] = useState(false)
  const canRunInstant = !sharedArtifactID && !incidentSnapshot && canRunInstantTest(permissions)
  const agentNames = useAgentNames(!sharedArtifactID && permissions.includes('agent.read'))
  const [params, setParams] = useSearchParams()
  const location = useLocation()
  const incident = useIncident(incidentSnapshot ? undefined : incidentId)
  usePageTitle((incidentSnapshot ?? incident.data)?.title, true)
  // A traffic rule keeps its router, site or network in its query.
  const subjects = useTrafficSubject(
    sharedArtifactID
      ? undefined
      : (incidentSnapshot ?? incident.data)?.signals?.find((one) => one.attributes?.query_view_id)
          ?.attributes?.query_view_id,
  )
  const changes = useIncidentChanges(incidentSnapshot ? undefined : incidentId)
  const resolve = useResolveIncident(incidentId)
  const reopen = useReopenIncident(incidentId)
  const take = useTakeIncident(incidentId)
  const remediations = useRemediations(!sharedArtifactID)
  const createProposal = useCreateRemediationProposal()
  const createShare = useCreateIncidentShare(incidentId)
  const revokeShare = useRevokeIncidentShare()
  const exportEvidence = useExportIncidentEvidence(incidentId)
  const createCorrelationOverride = useCreateIncidentCorrelationOverride(incidentId)
  const reverseCorrelationOverride = useReverseIncidentCorrelationOverride(incidentId)
  // api-error-covered: createCorrelationOverride, reverseCorrelationOverride — CorrelationDecision
  // supplies a distinct onError toast to each mutate call and preserves the active state on failure.
  const { push } = useToast()
  const [explanation, setExplanation] = useState<Answer | undefined>(sharedAnswer)
  const [shareLink, setShareLink] = useState<string>()
  const [lastShare, setLastShare] = useState<IncidentShareArtifact>()

  useEffect(() => setExplanation(sharedAnswer), [sharedAnswer])

  const inc = incidentSnapshot ?? incident.data
  const signalRows = useMemo<SignalRow[]>(
    () =>
      (inc?.signals ?? []).map((signal, index) => ({
        id: signalID(incidentId, index, signal),
        index,
        signal,
      })),
    [inc?.signals, incidentId],
  )
  const selectedSourceID = sourceIDForSelection(pivotContext)
  const selectedSignal = signalRows.find((row) => row.id === selectedSourceID)
  const currentPivotIPs = useMemo(
    () =>
      selectedSignal
        ? observedIPs([
            {
              target: selectedSignal.signal.target,
              ...selectedSignal.signal.attributes,
            },
          ])
        : [],
    [selectedSignal],
  )
  const selectedChange = changes.data?.find((candidate) => candidate.event.id === selectedSourceID)
  const clockItems = useMemo<IncidentClockItem[]>(() => {
    const items: IncidentClockItem[] = signalRows.map((row) => ({
      id: row.id,
      laneID: planeGroupID(row.signal.plane),
      meta: row.signal.plane,
      title: row.signal.title || row.signal.kind,
      occurredAt: row.signal.occurred_at,
      severity: isEnd(row.signal) ? 'info' : row.signal.severity,
      kind: 'signal',
    }))
    for (const candidate of changes.data ?? []) {
      items.push({
        id: candidate.event.id,
        laneID: 'change',
        meta: 'change',
        title: candidate.event.title,
        occurredAt: candidate.event.occurred_at,
        kind: 'change',
      })
    }
    return items.sort((a, b) => a.occurredAt.localeCompare(b.occurredAt))
  }, [changes.data, signalRows])
  const clockLanes = useMemo<IncidentClockLane[]>(
    () => [
      ...PLANE_GROUPS.map((group) => ({ id: group.id, label: t(group.labelKey) })),
      { id: 'other', label: t('incidents.room.plane.other') },
      { id: 'change', label: t('incidents.room.changes.title') },
    ],
    [t],
  )

  const copyCitedShareLink = useCallback(
    (roomIncident: Incident) => {
      createShare.mutate(
        {
          context: {
            from: pivotContext.from ?? roomIncident.started_at,
            to: pivotContext.to ?? roomIncident.last_seen_at,
            filters: pivotContext.filters,
            ...(pivotContext.selection ? { selection: pivotContext.selection } : {}),
          },
        },
        {
          onSuccess: (artifact) => {
            const url = new URL(appPath('/incidents'), window.location.origin)
            url.searchParams.set('share', artifact.id)
            const stableLink = url.toString()
            setShareLink(stableLink)
            setLastShare(artifact)
            void navigator.clipboard?.writeText(stableLink).catch(() => undefined)
            push({
              tone: 'success',
              title: t('incidents.share.copied'),
              message: t('incidents.share.expires', { expires: artifact.expires_at }),
            })
          },
          onError: () =>
            push({
              tone: 'danger',
              title: t('incidents.share.failed'),
              message: t('incidents.share.failedDescription'),
            }),
        },
      )
    },
    [createShare, pivotContext, push, t],
  )

  const revokeCitedShare = (id: string) => {
    revokeShare.mutate(id, {
      onSuccess: () => {
        setLastShare(undefined)
        setShareLink(undefined)
        if (sharedArtifactID === id) {
          const next = new URLSearchParams(params)
          next.delete('share')
          setParams(next, { replace: true })
        }
        push({ tone: 'success', title: t('incidents.share.revoked') })
      },
      onError: () => push({ tone: 'danger', title: t('incidents.share.revokeFailed') }),
    })
  }

  // WEB-13: a ?task=incident-share URL must NOT create a share on load —
  // createShare is a persisting POST (a fresh server-side RCA), so a crafted or
  // bookmarked link would be a confused-deputy mutation. The share is minted
  // only when the intent arrives as navigation STATE, which the command palette
  // sets on an explicit in-app activation and a plain URL/bookmark can never
  // carry. The query param is stripped either way so the URL stays clean.
  useEffect(() => {
    if (params.get('task') !== 'incident-share') return
    const next = new URLSearchParams(params)
    next.delete('task')
    setParams(next, { replace: true })
    const intent = (location.state as { task?: string } | null)?.task
    if (intent === 'incident-share' && explanation && inc) {
      copyCitedShareLink(inc)
    }
  }, [params, setParams, location.state, explanation, inc, copyCitedShareLink])

  if (!incidentSnapshot && incident.isLoading)
    return <LoadingState label={t('incidents.loadingOne')} />
  if ((!incidentSnapshot && incident.isError) || !inc)
    return <ErrorState description={t('incidents.errorOne')} headingLevel={2} />
  const roomIncident = inc
  const iAmOnIt = inc.taken?.user_id === user.id

  const canPropose = Boolean(remediations.data)
  const remediationError = remediations.isError && !isApiStatus(remediations.error, 404)
  const entities = [...new Set([...subjects, ...entityValues(inc, (id) => agentNames.get(id))])]
  const target = readableTarget(inc)
  // A test on demand helps where a test saw the trouble, and not where only traffic was counted.
  const aboutTests = signalRows.some((row) => planeGroupID(row.signal.plane) === 'synthetic')
  const silent = PLANE_GROUPS.filter(
    (group) => !signalRows.some((row) => group.aliases.has(row.signal.plane.toLowerCase())),
  )
  const knownPlanes = new Set(PLANE_GROUPS.flatMap((group) => Array.from(group.aliases)))
  const otherSignals = signalRows.filter(
    (row) => !knownPlanes.has(row.signal.plane.toLowerCase()) && row.signal.plane !== 'change',
  )
  const topologyEntity = topologyEntityForEvidence(selectedSignal?.signal, selectedChange)
  const pathTarget = pathTargetForEvidence(selectedSignal?.signal)
  const pathHref =
    pathTarget && selectedSourceID
      ? pivotHref('/path', {
          ...pivotContext,
          incidentId: roomIncident.id,
          from: roomIncident.started_at,
          to: roomIncident.last_seen_at,
          filters: {
            ...pivotContext.filters,
            path_target: pathTarget,
            path_source_evidence: selectedSourceID,
          },
          selection: undefined,
          returnTo: `/incidents?incident=${encodeURIComponent(roomIncident.id)}`,
        })
      : undefined
  const topologyHref =
    topologyEntity && selectedSourceID
      ? pivotHref(
          '/topology',
          {
            ...pivotContext,
            incidentId: roomIncident.id,
            from: roomIncident.started_at,
            to: roomIncident.last_seen_at,
            filters: {
              ...pivotContext.filters,
              topology_source_evidence: selectedSourceID,
            },
            selection: { kind: 'entity', id: topologyEntity },
            returnTo:
              pivotContext.returnTo ?? `/incidents?incident=${encodeURIComponent(roomIncident.id)}`,
          },
          { preview: 'blast' },
        )
      : undefined
  const configHref =
    selectedChange?.event.config && selectedSourceID
      ? pivotHref(
          '/planes/device',
          {
            ...pivotContext,
            incidentId: roomIncident.id,
            from: roomIncident.started_at,
            to: roomIncident.last_seen_at,
            selection: { kind: 'evidence', id: selectedSourceID },
            returnTo:
              pivotContext.returnTo ?? `/incidents?incident=${encodeURIComponent(roomIncident.id)}`,
          },
          {
            config: selectedChange.event.config.current_id,
            previous_config: selectedChange.event.config.previous_id,
          },
        )
      : undefined
  const checkpointEvidence =
    lastShare?.answer.evidence.find((evidence) => evidence.fields?.id === selectedSourceID) ??
    lastShare?.answer.evidence[0]
  const checkpointSource =
    lastShare && checkpointEvidence
      ? {
          share_id: lastShare.id,
          evidence_id: checkpointEvidence.id,
          title: checkpointEvidence.title || checkpointEvidence.id,
        }
      : undefined
  const canWriteIncident = permissions.includes('incident.write')

  function selectEvidence(id: string) {
    setParams(
      replacePivotContext(params, {
        ...pivotContext,
        incidentId: roomIncident.id,
        from: roomIncident.started_at,
        to: roomIncident.last_seen_at,
        selection: { kind: 'evidence', id },
      }),
    )
  }

  function selectExplanationEvidence(evidence: Evidence) {
    const sourceID = evidence.fields?.id
    if (typeof sourceID === 'string' && sourceID) selectEvidence(sourceID)
  }

  function proposeIncidentReview() {
    const proposal = explanation
      ? proposalFromAnswer(explanation, {
          incidentID: roomIncident.id,
          target: incidentTarget(roomIncident),
        })
      : proposalFromIncident(roomIncident)
    createProposal.mutate(proposal, {
      onSuccess: (proposal) =>
        push({
          tone: 'success',
          title: t('incidents.toast.proposalCreated'),
          message: t('incidents.toast.proposalCreatedMessage', { id: proposal.id }),
        }),
      onError: (error) =>
        push({
          tone: 'danger',
          title: t('incidents.toast.proposalFailed'),
          message:
            error instanceof Error ? error.message : t('incidents.toast.proposalFailedMessage'),
        }),
    })
  }

  function takeIncident(taken: boolean) {
    take.mutate(
      { taken, from: roomIncident.taken?.user_id },
      {
        onSuccess: () =>
          push({
            tone: 'success',
            title: t(taken ? 'incidents.taken.done' : 'incidents.taken.released'),
            message: t(taken ? 'incidents.taken.doneMessage' : 'incidents.taken.releasedMessage'),
          }),
        // Somebody else was faster: the server says who.
        onError: (error) =>
          push({ tone: 'danger', title: t('incidents.taken.failed'), message: error.message }),
      },
    )
  }

  function resolveIncident() {
    resolve.mutate(undefined, {
      onError: (error) =>
        push({
          tone: 'danger',
          title: 'Resolve failed',
          message:
            error instanceof Error
              ? error.message
              : 'The incident remains open because the update failed.',
        }),
    })
  }

  function reopenIncident() {
    reopen.mutate(undefined, {
      onError: (error) =>
        push({
          tone: 'danger',
          title: t('incidents.action.reopenFailed'),
          message: error instanceof Error ? error.message : t('incidents.action.reopenFailed'),
        }),
    })
  }

  function downloadEvidencePackage() {
    exportEvidence.mutate(undefined, {
      onSuccess: (bytes) => {
        const blob = new Blob([bytes as BlobPart], {
          type: 'application/vnd.probectl.evidence+json',
        })
        const href = URL.createObjectURL(blob)
        const anchor = document.createElement('a')
        anchor.href = href
        anchor.download = `probectl-incident-${roomIncident.id}-evidence.json`
        anchor.click()
        URL.revokeObjectURL(href)
        push({
          tone: 'success',
          title: t('incidents.export.complete'),
          message: t('incidents.export.verify'),
        })
      },
      onError: (error) =>
        push({
          tone: 'danger',
          title: t('incidents.export.failed'),
          message: error instanceof Error ? error.message : t('incidents.export.failedDescription'),
        }),
    })
  }

  return (
    <section className={styles.room} aria-label={t('incidents.room.aria')}>
      {showInstant && canRunInstant ? (
        <InstantTestRunDialog key={tenant.id + incidentId} onClose={() => setShowInstant(false)} />
      ) : null}
      <Card>
        <CardHeader
          title={inc.title || target || t('incidents.fallbackTitle')}
          actions={
            <div className={styles.actions}>
              {canRunInstant && aboutTests ? (
                <Button variant="secondary" onClick={() => setShowInstant(true)}>
                  {t('instant.run')}
                </Button>
              ) : null}
              {!sharedArtifactID && inc.status === 'open' && canWriteIncident ? (
                <Button
                  variant={inc.taken ? 'secondary' : 'primary'}
                  onClick={() => takeIncident(!iAmOnIt)}
                  disabled={take.isPending}
                >
                  {t(
                    iAmOnIt
                      ? 'incidents.action.release'
                      : inc.taken
                        ? 'incidents.action.takeOver'
                        : 'incidents.action.take',
                  )}
                </Button>
              ) : null}
              {sharedArtifactID ? null : inc.status === 'open' ? (
                <Button
                  variant="secondary"
                  onClick={resolveIncident}
                  disabled={!canWriteIncident || resolve.isPending}
                >
                  {t('incidents.action.resolve')}
                </Button>
              ) : (
                <Button
                  variant="secondary"
                  onClick={reopenIncident}
                  disabled={!canWriteIncident || reopen.isPending}
                >
                  {t('incidents.action.reopen')}
                </Button>
              )}
              {inc.status === 'open' ? (
                <Badge tone="warning">{t('incidents.status.open')}</Badge>
              ) : (
                <Badge tone="neutral">{t('incidents.status.resolved')}</Badge>
              )}
            </div>
          }
        />
        <CardBody>
          <IncidentStory incident={inc} changes={changes.data ?? []} />
          <dl className={styles.summaryGrid}>
            <div>
              <dt>{t('incidents.meta.severity')}</dt>
              <dd>
                <Badge tone={severityTone(inc.severity)}>{inc.severity}</Badge>
              </dd>
            </div>
            {target ? (
              <div>
                <dt>{t('incidents.meta.target')}</dt>
                <dd>{target}</dd>
              </div>
            ) : null}
            <div>
              <dt>{t('incidents.meta.signals')}</dt>
              <dd>{inc.signal_count}</dd>
            </div>
            <div>
              <dt>{t('incidents.meta.started')}</dt>
              <dd>
                <DateTime value={inc.started_at} />
              </dd>
            </div>
            <div>
              <dt>{t('incidents.meta.lastActivity')}</dt>
              <dd>
                <DateTime value={inc.last_seen_at} />
              </dd>
            </div>
            {sharedArtifactID || (inc.status !== 'open' && !inc.taken) ? null : (
              <div>
                <dt>{t('incidents.taken.label')}</dt>
                <dd>
                  {!inc.taken
                    ? t('incidents.taken.nobody')
                    : iAmOnIt
                      ? t('incidents.taken.you', { name: inc.taken.by })
                      : inc.taken.by}
                  {inc.taken ? (
                    <span className="block text-caption text-muted-foreground">
                      <DateTime value={inc.taken.at} />
                    </span>
                  ) : null}
                </dd>
              </div>
            )}
          </dl>
          {inc.signals_truncated ? (
            <p className={styles.coverageWarning} role="status">
              {t('incidents.room.coverage.truncated', {
                returned: inc.signals?.length ?? 0,
                total: inc.signal_count,
              })}
            </p>
          ) : null}
        </CardBody>
      </Card>

      <ExplainView
        surface="incident"
        action={t('incidents.explain')}
        question={questionForIncident(roomIncident)}
        subject={{
          incident_id: roomIncident.id,
          target: readableTarget(roomIncident),
          prefix: roomIncident.prefix,
        }}
        pivotContext={{
          ...pivotContext,
          incidentId: roomIncident.id,
          from: roomIncident.started_at,
          to: roomIncident.last_seen_at,
        }}
        onEvidenceSelect={selectExplanationEvidence}
        onAnswer={setExplanation}
        initialAnswer={sharedAnswer}
      />

      {sharedArtifactID ? (
        <Card>
          <CardHeader title={t('incidents.share.snapshot')} />
          <CardBody>
            <p className={styles.nextStep}>
              {t('incidents.share.snapshotDescription', { expires: sharedExpiresAt ?? '' })}
            </p>
            <dl className={styles.summaryGrid}>
              <div>
                <dt>{t('incidents.share.from')}</dt>
                <dd>{pivotContext.from ? <DateTime value={pivotContext.from} /> : '—'}</dd>
              </div>
              <div>
                <dt>{t('incidents.share.to')}</dt>
                <dd>{pivotContext.to ? <DateTime value={pivotContext.to} /> : '—'}</dd>
              </div>
              <div>
                <dt>{t('incidents.share.filters')}</dt>
                <dd>
                  {Object.entries(pivotContext.filters).length > 0
                    ? Object.entries(pivotContext.filters)
                        .sort(([left], [right]) => left.localeCompare(right))
                        .map(([key, value]) => <code key={key}>{`${key}=${value}`}</code>)
                    : '—'}
                </dd>
              </div>
              <div>
                <dt>{t('incidents.share.selection')}</dt>
                <dd>{pivotContext.selection ? <code>{pivotContext.selection.id}</code> : '—'}</dd>
              </div>
            </dl>
            {canWriteIncident ? (
              <Button
                variant="secondary"
                onClick={() => revokeCitedShare(sharedArtifactID)}
                disabled={revokeShare.isPending}
              >
                {t('incidents.share.revoke')}
              </Button>
            ) : null}
          </CardBody>
        </Card>
      ) : explanation ? (
        <Card>
          <CardHeader title={t('incidents.share.title')} />
          <CardBody>
            <p className={styles.nextStep}>{t('incidents.share.description')}</p>
            <div className={styles.actions}>
              <Button
                variant="secondary"
                onClick={() => copyCitedShareLink(roomIncident)}
                disabled={createShare.isPending}
              >
                {createShare.isPending ? t('incidents.share.creating') : t('incidents.share.copy')}
              </Button>
              <Button
                variant="secondary"
                onClick={downloadEvidencePackage}
                disabled={exportEvidence.isPending}
              >
                {exportEvidence.isPending
                  ? t('incidents.export.creating')
                  : t('incidents.export.download')}
              </Button>
              {shareLink ? <a href={shareLink}>{t('incidents.share.open')}</a> : null}
              {lastShare && canWriteIncident ? (
                <Button
                  variant="secondary"
                  onClick={() => revokeCitedShare(lastShare.id)}
                  disabled={revokeShare.isPending}
                >
                  {t('incidents.share.revoke')}
                </Button>
              ) : null}
            </div>
          </CardBody>
        </Card>
      ) : null}

      <Card>
        <CardHeader
          title={t('incidents.room.clock.title')}
          description={t('incidents.room.clock.description')}
        />
        <CardBody>
          <IncidentClock
            lanes={clockLanes}
            items={clockItems}
            selectedID={selectedSourceID}
            onSelect={selectEvidence}
            label={t('incidents.room.clock.aria')}
            windowStart={roomIncident.started_at}
            windowEnd={roomIncident.last_seen_at}
          />
        </CardBody>
      </Card>

      <div className={styles.workspace}>
        <div className={styles.evidenceColumn}>
          <Card>
            <CardHeader
              title={t('incidents.room.evidence.title')}
              description={t('incidents.room.evidence.description')}
            />
            <CardBody>
              <div className={styles.planeGroups}>
                {PLANE_GROUPS.filter((group) => !silent.includes(group)).map((group) => {
                  const rows = signalRows.filter((row) =>
                    group.aliases.has(row.signal.plane.toLowerCase()),
                  )
                  return (
                    <PlaneEvidence
                      key={group.id}
                      label={t(group.labelKey)}
                      rows={rows}
                      selectedID={selectedSourceID}
                      onSelect={selectEvidence}
                      agentNames={agentNames}
                      t={t}
                    />
                  )
                })}
                {otherSignals.length > 0 ? (
                  <PlaneEvidence
                    label={t('incidents.room.plane.other')}
                    rows={otherSignals}
                    selectedID={selectedSourceID}
                    onSelect={selectEvidence}
                    agentNames={agentNames}
                    t={t}
                  />
                ) : null}
                {silent.length > 0 ? (
                  <p className={styles.coverageGap} role="status">
                    {t('incidents.room.coverage.missing', {
                      planes: silent.map((group) => t(group.labelKey)).join(', '),
                    })}
                  </p>
                ) : null}
              </div>
            </CardBody>
          </Card>

          {!sharedArtifactID ? (
            <ChangeEvidence
              candidates={changes.data}
              isLoading={changes.isLoading}
              isError={changes.isError}
              selectedID={selectedSourceID}
              onSelect={selectEvidence}
              t={t}
            />
          ) : null}
        </div>

        <div className={styles.inspectorColumn} aria-label={t('incidents.room.inspector.aria')}>
          <Card>
            <CardHeader title={t('incidents.room.entities.title')} />
            <CardBody>
              {entities.length > 0 ? (
                <ul className={styles.entities}>
                  {entities.map((entity) => (
                    <li key={entity}>
                      <Badge tone="neutral" className="whitespace-normal break-all">
                        {entity}
                      </Badge>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className={styles.coverageWarning}>{t('incidents.room.entities.empty')}</p>
              )}
            </CardBody>
          </Card>

          <EvidenceInspector
            signal={selectedSignal?.signal}
            change={selectedChange}
            pathHref={pathHref}
            pathTarget={pathTarget}
            topologyHref={topologyHref}
            topologyEntity={topologyEntity}
            configHref={configHref}
            t={t}
          />

          {!sharedArtifactID ? (
            <>
              <IncidentFieldReceipt signal={selectedSignal?.signal} incidentID={roomIncident.id} />
              <IncidentDDoSReceipt
                signal={selectedSignal?.signal}
                incidentID={roomIncident.id}
                allowRoutingReview={canPropose && permissions.includes('remediation.propose')}
              />
            </>
          ) : null}

          {!sharedArtifactID ? (
            <EntityCurrentPivot ips={currentPivotIPs} source="incident" />
          ) : null}

          {!sharedArtifactID ? (
            <CorrelationDecision
              incident={roomIncident}
              signal={selectedSignal?.signal}
              canWrite={canWriteIncident}
              createOverride={createCorrelationOverride}
              reverseOverride={reverseCorrelationOverride}
              onToast={push}
            />
          ) : null}

          {!sharedArtifactID ? (
            <Card>
              <CardHeader title={t('incidents.room.next.title')} />
              <CardBody>
                <p className={styles.nextStep}>{t('incidents.room.next.description')}</p>
                <p className={styles.safety}>{t('incidents.room.next.safety')}</p>
                {remediationError ? (
                  <ErrorState
                    title="Remediation availability unknown"
                    description="Could not determine whether guarded, human-approved proposals are available."
                  />
                ) : null}
                {!canWriteIncident ? (
                  <p className={styles.safety}>
                    incident.write is required to resolve or reopen an incident.
                  </p>
                ) : null}
                <div className={styles.actions}>
                  {canPropose ? (
                    <Button
                      variant="secondary"
                      onClick={proposeIncidentReview}
                      disabled={createProposal.isPending}
                    >
                      {createProposal.isPending
                        ? t('incidents.action.proposing')
                        : t('incidents.action.propose')}
                    </Button>
                  ) : null}
                </div>
              </CardBody>
            </Card>
          ) : null}
        </div>
      </div>

      {!sharedArtifactID ? (
        <details className={styles.tools}>
          <summary>{t('incidents.room.tools')}</summary>
          <div className={styles.toolsList}>
            {!incidentSnapshot ? <IncidentReportCard incident={roomIncident} /> : null}
            <IncidentVerdictCard incident={roomIncident} />
            <IncidentImpactCard incident={roomIncident} />
            <IncidentCarrierCard incident={roomIncident} />
            {!incidentSnapshot ? <IncidentDraftCard incident={roomIncident} /> : null}
          </div>
        </details>
      ) : null}

      {!sharedArtifactID ? (
        <InvestigationJournal
          incidentID={roomIncident.id}
          checkpointSource={checkpointSource}
          canWrite={canWriteIncident}
        />
      ) : null}
    </section>
  )
}

/** Why a signal was put into an incident. A reason that has no words here shows itself. */
const WHY_HERE: Record<string, string> = {
  no_related_open_incident: 'It began this incident: no open one was about the same thing.',
  within_window_and_shared_target_or_prefix:
    'It came close in time to the rest, and names the same target or network.',
  within_window_and_same_verified_entity:
    'It came close in time to the rest, and is about the same thing.',
  same_finding_on_same_target_again: 'It is the same finding on the same target, again.',
  same_alert_again: 'It is the same alert as one in here, again.',
  same_cause: 'What this incident is about explains it too.',
  within_window_and_same_cause:
    'It came close in time to the rest, and one thing explains all of them.',
  end_of_an_alert_in_this_incident: 'It is the end of an alert in here.',
  operator_ungroup_override_created_independent_incident:
    'Somebody moved it out of another incident, and it began this one.',
  operator_ungroup_override_then_related_independent_incident:
    'Somebody moved it out of another incident, and it fits this one.',
}

function CorrelationDecision({
  incident,
  signal,
  canWrite,
  createOverride,
  reverseOverride,
  onToast,
}: {
  incident: Incident
  signal?: Signal
  canWrite: boolean
  createOverride: ReturnType<typeof useCreateIncidentCorrelationOverride>
  reverseOverride: ReturnType<typeof useReverseIncidentCorrelationOverride>
  onToast: ReturnType<typeof useToast>['push']
}) {
  const { locale } = useI18n()
  const [reason, setReason] = useState('')
  if (!signal) return null
  const attributes = signal.attributes ?? {}
  const parentID = attributes['correlation.parent_incident_id']
  const why = attributes['correlation.reason']
  const gap = Number(attributes['correlation.freshness_seconds'] ?? 0)
  const activeOverride = (incident.correlation_overrides ?? []).find(
    (item) => item.active && item.source_signal_id === signal.id,
  )
  const history = (incident.correlation_overrides ?? []).filter(
    (item) => item.source_signal_id === signal.id,
  )
  const pending = createOverride.isPending || reverseOverride.isPending
  const cleanReason = reason.trim()

  function ungroup() {
    if (!signal?.id || !cleanReason) return
    createOverride.mutate(
      { signal_id: signal.id, reason: cleanReason },
      {
        onSuccess: () => {
          setReason('')
          onToast({
            tone: 'success',
            title: 'Moved to an incident of its own',
            message: 'What follows and is the same goes there too, until you undo it.',
          })
        },
        onError: (error) =>
          onToast({
            tone: 'danger',
            title: 'Could not move it',
            message: error instanceof Error ? error.message : 'Nothing was changed.',
          }),
      },
    )
  }

  function reverse(override: IncidentCorrelationOverride) {
    if (!cleanReason) return
    reverseOverride.mutate(
      { override_id: override.id, reason: cleanReason },
      {
        onSuccess: () => {
          setReason('')
          onToast({
            tone: 'success',
            title: 'Undone',
            message: 'What follows is grouped as before. Both incidents stay.',
          })
        },
        onError: (error) =>
          onToast({
            tone: 'danger',
            title: 'Could not undo it',
            message: error instanceof Error ? error.message : 'Nothing was changed.',
          }),
      },
    )
  }

  return (
    <Card>
      <CardHeader
        title="Why it is in this incident"
        description="What comes close in time and is about the same thing goes into one incident. That says nothing about the cause. If this does not belong here, move it out."
      />
      <CardBody>
        <p>
          {why ? (WHY_HERE[why] ?? why) : 'Why it was put here was not recorded.'}
          {gap > 0 ? ` ${formatDuration(gap, locale)} lay between it and the one before.` : null}
        </p>
        {parentID && parentID !== incident.id ? (
          <p>
            <Link to={`/incidents?incident=${encodeURIComponent(parentID)}`}>
              Open the incident it came to first
            </Link>
          </p>
        ) : null}
        {history.map((override) => (
          <p key={override.id} className={styles.safety}>
            {override.active ? 'Moved to an incident of its own' : 'Moved out, and that was undone'}
            : {override.reason}. By {override.created_by}, <DateTime value={override.created_at} />.{' '}
            <Link to={`/incidents?incident=${encodeURIComponent(override.detached_incident_id)}`}>
              Open that incident
            </Link>
          </p>
        ))}
        {canWrite &&
        signal.id &&
        (activeOverride || attributes['correlation.state'] === 'grouped') ? (
          <>
            <Field
              label={activeOverride ? 'Why undo it?' : 'Why does it belong on its own?'}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              maxLength={500}
              hint="Required. The audit log keeps it."
            />
            <Button
              variant="secondary"
              disabled={pending || !cleanReason}
              onClick={() => (activeOverride ? reverse(activeOverride) : ungroup())}
            >
              {activeOverride ? 'Undo the move' : 'Move it to its own incident'}
            </Button>
          </>
        ) : (
          <p className={styles.safety}>
            {canWrite
              ? 'It began this incident, so there is nothing to move.'
              : 'Moving it takes the incident.write permission.'}
          </p>
        )}
      </CardBody>
    </Card>
  )
}

function PlaneEvidence({
  label,
  rows,
  selectedID,
  onSelect,
  agentNames,
  t,
}: {
  label: string
  rows: SignalRow[]
  selectedID?: string
  onSelect: (id: string) => void
  agentNames: ReadonlyMap<string, string>
  t: (key: MessageKey, vars?: Record<string, string | number>) => string
}) {
  const columns: Column<SignalRow>[] = [
    {
      key: 'time',
      header: t('incidents.room.column.time'),
      render: (row) => <DateTime value={row.signal.occurred_at} />,
    },
    {
      key: 'evidence',
      header: t('incidents.room.column.evidence'),
      render: (row) => (
        <div className="flex flex-col items-start">
          <Button
            size="sm"
            className="h-auto whitespace-normal py-1 text-start"
            variant={selectedID === row.id ? 'primary' : 'ghost'}
            aria-pressed={selectedID === row.id}
            onClick={() => onSelect(row.id)}
          >
            {row.signal.title || row.signal.kind}
          </Button>
          {agentNames.has(row.signal.attributes?.agent_id ?? '') ? (
            <span className="px-3 text-caption text-muted-foreground">
              {t('incidents.room.measuredBy', {
                agent: agentNames.get(row.signal.attributes?.agent_id ?? '') ?? '',
              })}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      key: 'severity',
      header: t('incidents.column.severity'),
      render: (row) => (
        <StatusDot
          tone={isEnd(row.signal) ? 'success' : severityTone(row.signal.severity)}
          label={isEnd(row.signal) ? t('incidents.signal.ended') : row.signal.severity}
        />
      ),
    },
  ]
  return (
    <section className={styles.planeGroup} aria-label={label}>
      <h3>{label}</h3>
      <Table
        caption={t('incidents.room.table.caption', { plane: label })}
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        maxRows={100}
      />
    </section>
  )
}

function ChangeEvidence({
  candidates,
  isLoading,
  isError,
  selectedID,
  onSelect,
  t,
}: {
  candidates?: ChangeCandidate[]
  isLoading: boolean
  isError: boolean
  selectedID?: string
  onSelect: (id: string) => void
  t: (key: MessageKey, vars?: Record<string, string | number>) => string
}) {
  return (
    <Card>
      <CardHeader
        title={t('incidents.room.changes.title')}
        description={t('incidents.room.changes.description')}
      />
      <CardBody>
        {isLoading ? (
          <LoadingState label={t('incidents.room.changes.loading')} />
        ) : isError ? (
          <p className={styles.coverageGap} role="status">
            {t('incidents.room.changes.error')}
          </p>
        ) : !candidates || candidates.length === 0 ? (
          <p className={styles.coverageGap} role="status">
            {t('incidents.room.changes.empty')}
          </p>
        ) : (
          <ol className={styles.changes}>
            {candidates.map((candidate) => (
              <li key={candidate.event.id}>
                <Button
                  variant={selectedID === candidate.event.id ? 'primary' : 'ghost'}
                  className="h-auto max-w-full justify-start justify-self-start whitespace-normal py-1 text-start"
                  aria-pressed={selectedID === candidate.event.id}
                  onClick={() => onSelect(candidate.event.id)}
                >
                  {candidate.event.title}
                </Button>
                <span className="text-caption text-muted-foreground">
                  <DateTime value={candidate.event.occurred_at} /> · {candidate.reason} ·{' '}
                  {t('incidents.room.changes.score', { score: Math.round(candidate.score * 100) })}
                </span>
              </li>
            ))}
          </ol>
        )}
      </CardBody>
    </Card>
  )
}

function topologyEntityForEvidence(signal?: Signal, change?: ChangeCandidate): string | undefined {
  const knownID = (value?: string) => {
    const clean = value?.trim()
    return clean && /^(agent|hop|host|service|prefix|as|device):/.test(clean) ? clean : undefined
  }
  const direct =
    knownID(signal?.target) ??
    knownID(signal?.prefix) ??
    knownID(change?.event.target) ??
    knownID(change?.event.prefix)
  if (direct) return direct
  if (signal?.prefix) return `prefix:${signal.prefix}`
  if (change?.event.prefix) return `prefix:${change.event.prefix}`
  const attributes = signal?.attributes ?? {}
  const plane = signal?.plane.toLowerCase() ?? ''
  for (const [key, kind] of [
    ['service', 'service'],
    ['device', 'device'],
    ['host', 'host'],
    ['node', 'host'],
    // An agent is in trouble itself only in the fleet's own alerts. Elsewhere it measured.
    ...(plane === 'fleet' ? ([['agent_id', 'agent']] as const) : []),
  ] as const) {
    const value = attributes[key]?.trim()
    if (value) return `${kind}:${value}`
  }
  const target = signal?.target?.trim() ?? change?.event.target?.trim()
  if (!target) return undefined
  if (plane === 'flow' || plane === 'ebpf' || plane === 'host' || plane === 'l7') {
    return `service:${target}`
  }
  if (plane === 'device' || plane === 'telemetry') return `device:${target}`
  if (plane === 'bgp' || plane === 'routing') return `prefix:${target}`
  if (/^[0-9a-f:.]+$/i.test(target)) return `host:${target}`
  return undefined
}

function pathTargetForEvidence(signal?: Signal): string | undefined {
  if (!signal) return undefined
  const plane = signal.plane.toLowerCase()
  if (!['network', 'synthetic', 'path', 'canary'].includes(plane)) return undefined
  return signal.target?.trim() || undefined
}

function EvidenceInspector({
  signal,
  change,
  pathHref,
  pathTarget,
  topologyHref,
  topologyEntity,
  configHref,
  t,
}: {
  signal?: Signal
  change?: ChangeCandidate
  pathHref?: string
  pathTarget?: string
  topologyHref?: string
  topologyEntity?: string
  configHref?: string
  t: (key: MessageKey, vars?: Record<string, string | number>) => string
}) {
  return (
    <Card>
      <CardHeader title={t('incidents.room.inspector.title')} />
      <CardBody>
        {signal ? (
          <dl className={styles.inspector}>
            <div>
              <dt>{t('incidents.room.inspector.plane')}</dt>
              <dd>{t(planeGroup(signal.plane)?.labelKey ?? 'incidents.room.plane.other')}</dd>
            </div>
            <div>
              <dt>{t('incidents.room.column.kind')}</dt>
              <dd>{signal.kind}</dd>
            </div>
            <div>
              <dt>{t('incidents.room.column.time')}</dt>
              <dd>
                <DateTime value={signal.occurred_at} />
              </dd>
            </div>
            <div>
              <dt>{t('incidents.meta.target')}</dt>
              <dd>{signal.target || signal.prefix || '—'}</dd>
            </div>
            {signal.summary ? (
              <div>
                <dt>{t('incidents.room.inspector.summary')}</dt>
                <dd>{signal.summary}</dd>
              </div>
            ) : null}
          </dl>
        ) : change ? (
          <dl className={styles.inspector}>
            <div>
              <dt>{t('incidents.room.inspector.plane')}</dt>
              <dd>{t('incidents.room.changes.title')}</dd>
            </div>
            <div>
              <dt>{t('incidents.room.column.kind')}</dt>
              <dd>{change.event.kind}</dd>
            </div>
            <div>
              <dt>{t('incidents.room.column.time')}</dt>
              <dd>
                <DateTime value={change.event.occurred_at} />
              </dd>
            </div>
            <div>
              <dt>{t('incidents.room.inspector.summary')}</dt>
              <dd>{change.reason}</dd>
            </div>
          </dl>
        ) : (
          <EmptyState
            title={t('incidents.room.inspector.emptyTitle')}
            description={t('incidents.room.inspector.emptyDescription')}
          />
        )}
        {change?.event.routing ? <RoutingChangeMetadata reference={change.event.routing} /> : null}
        {pathHref && pathTarget ? (
          <div className={styles.topologyPivot}>
            <Link to={pathHref}>See the path to {pathTarget}</Link>
            <span>How the way there looked around that time.</span>
          </div>
        ) : null}
        {topologyHref && topologyEntity ? (
          <div className={styles.topologyPivot}>
            <Link to={topologyHref}>
              See what depends on {topologyEntity.replace(/^[a-z]+:/, '')}
            </Link>
            <span>On the map, as if it failed. Nothing is changed.</span>
          </div>
        ) : null}
        {configHref ? (
          <div className={styles.topologyPivot}>
            <Link to={configHref}>{t('incidents.room.changes.reviewConfig')}</Link>
            <span>{t('incidents.room.changes.reviewConfigDescription')}</span>
          </div>
        ) : null}
      </CardBody>
    </Card>
  )
}
