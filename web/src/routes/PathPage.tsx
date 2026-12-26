// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import styles from './path.module.css'
import { Page } from './RoutePage'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  ErrorState,
  FirstRunPreview,
  Icon,
  LoadingState,
  Select,
  StatusDot,
  Table,
  TopologyPreview,
  useToast,
} from '../components'
import { useAuth } from '../auth/useAuth'
import { useTests } from '../api/tests'
import {
  useAssignPathTestContext,
  useCanonicalEntityLabels,
  useEntityContexts,
} from '../api/entities'
import {
  usePath,
  usePathEntities,
  useDiscoverPath,
  usePathHistory,
  type PathMeasurementFidelity,
  type PathSnapshot,
  type PathEntityHop,
  type PathVantage,
  controlPlaneVantage,
  usePathOverlay,
  usePathVantages,
} from '../api/paths'
import {
  severityTone,
  useChanges,
  useIncidents,
  type Incident,
  useIncidentsOfTest,
} from '../api/incidents'
import { RoutingChangeMetadata } from './RoutingChangeMetadata'
import type { MessageKey } from '../i18n/messages'
import { useI18n } from '../i18n/useI18n'
import { PathOverlayView } from '../viz/PathOverlayView'
import { PathProfile } from '../viz/PathProfile'
import { LossByHop } from '../viz/LossByHop'

// The geographic view carries the vendored world geometry — its own lazy
// chunk so the path route pays nothing until the tab is opened.
const PathGeoView = lazy(() => import('../viz/PathGeoView'))
import { NodeDetailModal } from '../viz/NodeDetailModal'
import { PathHopTable } from '../viz/PathHopTable'
import { PathHistoryPanel } from '../viz/PathHistoryPanel'
import {
  layoutPath,
  nothingStandsOut,
  SLOW_LINK_MS,
  worstPathNode,
  type VizNode,
} from '../viz/layout'
import { comparePlaces, type PlacesCompared } from '../viz/comparePlaces'
import { parsePivotContext, pivotHref, replacePivotContext } from './pivotContext'
import { latestTime, readPathView, writePathView, type PathView } from './pathViewLink'
import { ownedEntityIDs, ownedInterfaces } from '../viz/ownedInterfaces'
import { appPath } from '../lib/links'
import { ExplainView } from './ExplainView'
import { DateTime } from '../time/DateTime'
import { PathInterfaceHealthView } from './PathInterfaceHealthView'
import { AlertPathHealthSourceDialog } from './AlertPathHealthSourceDialog'
import type { AlertPathHealthSourceInput } from '../api/alerts'

const fidelityAcquisitionLabels: Record<PathMeasurementFidelity['acquisition_mode'], MessageKey> = {
  raw_icmp: 'path.fidelity.acquisition.rawIcmp',
  icmp_datagram: 'path.fidelity.acquisition.icmpDatagram',
  tcp_connect_raw_icmp: 'path.fidelity.acquisition.tcpConnectRawIcmp',
  tcp_connect: 'path.fidelity.acquisition.tcpConnect',
  mixed: 'path.fidelity.acquisition.mixed',
}

const fidelityTimingLabels: Record<PathMeasurementFidelity['timing_source'], MessageKey> = {
  application_monotonic: 'path.fidelity.timing.applicationMonotonic',
  mixed: 'path.fidelity.timing.mixed',
}

function inTimeWindow(value: string, from?: string, to?: string) {
  const timestamp = Date.parse(value)
  return (
    Number.isFinite(timestamp) &&
    (!from || timestamp >= Date.parse(from)) &&
    (!to || timestamp <= Date.parse(to))
  )
}

function overlapsTimeWindow(start: string, end: string, from?: string, to?: string) {
  const startAt = Date.parse(start)
  const endAt = Date.parse(end)
  return (
    Number.isFinite(startAt) &&
    Number.isFinite(endAt) &&
    (!from || endAt >= Date.parse(from)) &&
    (!to || startAt <= Date.parse(to))
  )
}

const placesInWords = ({ slow, fast, slowMs, moreMs, link }: PlacesCompared) =>
  `From ${slow} it takes ${Math.round(slowMs)} ms, ${Math.round(moreMs)} ms more than from ${fast}.` +
  (link
    ? ` The longest link on its way takes ${Math.round(link.ms)} ms: ${link.from} to ${link.to}.`
    : '')

export function PathPage() {
  const { t } = useI18n()
  const { permissions, tenant } = useAuth()
  const tests = useTests()
  const [params, setParams] = useSearchParams()
  // Every address write builds on the newest address, not on this render's:
  // two writes in one event would otherwise each start from the same params
  // and the second would undo the first.
  const latestParams = useRef(params)
  useLayoutEffect(() => {
    latestParams.current = params
  }, [params])
  const writeParams = useCallback(
    (build: (current: URLSearchParams) => URLSearchParams, options?: { replace?: boolean }) => {
      const current = latestParams.current
      const next = build(new URLSearchParams(current))
      if (next.toString() === current.toString()) return
      latestParams.current = next
      setParams(next, options)
    },
    [setParams],
  )
  const parsedPivot = useMemo(() => parsePivotContext(params), [params])
  const pivotContext = parsedPivot.context
  const chosen = pivotContext.filters.path_test ?? ''
  const requestedTarget = pivotContext.filters.path_target
  const requestedRoundID = pivotContext.filters.path_round
  const requestedComparisonID = pivotContext.filters.compare_round
  const requestedRoundIDs = useMemo(
    () =>
      Array.from(new Set([requestedRoundID, requestedComparisonID].filter(Boolean))).slice(0, 2),
    [requestedComparisonID, requestedRoundID],
  )
  const { push } = useToast()
  const [copiedLink, setCopiedLink] = useState(false)
  const [alertSource, setAlertSource] = useState<{
    tenantID: string
    testID: string
    input: AlertPathHealthSourceInput
  } | null>(null)
  // What the page shows (graph options, panel, vantage, pinned time) lives
  // in its own query parameters, so the address and a copied link open the
  // same view. Topology remains the default panel.
  const view = useMemo(() => readPathView(params), [params])
  const pathView = view.panel
  const autoCopyHandled = useRef(false)

  const testId =
    chosen ||
    tests.data?.find((candidate) => candidate.target === requestedTarget)?.id ||
    // The oldest one, because the list comes in no order that means something.
    [...(tests.data ?? [])].sort((a, b) =>
      (a.created_at ?? '').localeCompare(b.created_at ?? ''),
    )[0]?.id
  const test = tests.data?.find((t) => t.id === testId)
  // Where the path was traced from (blind test G1): the control plane, or one
  // of the tenant's agents that runs this test.
  const vantages = usePathVantages(testId)
  // The page opens on the first vantage that has a path: the control plane,
  // else an agent. An agent test is traced only by the agents it names, so with
  // no path yet it opens on its first probing agent.
  const isAgentTest = test?.type === 'agent'
  const defaultVantage =
    (vantages.data?.find((v) => v.has_path) ?? (isAgentTest ? vantages.data?.[0] : undefined))
      ?.vantage ?? controlPlaneVantage
  // A vantage from the link counts until the tenant's own vantage list says
  // otherwise; the API checks it again either way.
  const linkedVantage =
    view.vantage && (!vantages.data || vantages.data.some((v) => v.vantage === view.vantage))
      ? view.vantage
      : undefined
  const vantage = linkedVantage ?? defaultVantage
  const vantageName =
    vantages.data?.find((v) => v.vantage === vantage)?.agent_name ?? vantage.replace(/^agent:/, '')
  const targetLabel = isAgentTest ? agentTargetLabel(test?.target, vantages.data) : test?.target
  // A two-way agent test traces between its two agents, not to one target.
  const back = isAgentTest ? vantages.data?.find((v) => v.direction === 'reverse') : undefined
  const between = back ? `agent ${back.agent_name} and agent ${back.peer_agent_name}` : undefined
  // An agent test's round ends at the agent this vantage probes.
  const peerName = vantages.data?.find((v) => v.vantage === vantage)?.peer_agent_name
  const path = usePath(
    testId,
    vantage,
    vantages.isPending ? 'loading' : vantages.data?.find((v) => v.vantage === vantage)?.has_path,
  )
  const history = usePathHistory(testId, {
    from: pivotContext.from,
    to: pivotContext.to,
    vantage,
  })
  const exactRoundIDs = useMemo(() => {
    if (!history.isSuccess) return []
    const inWindow = new Set((history.data ?? []).map((round) => round.id))
    return requestedRoundIDs.filter((id) => !inWindow.has(id))
  }, [history.data, history.isSuccess, requestedRoundIDs])
  const linkedHistory = usePathHistory(
    testId,
    { roundIds: exactRoundIDs, vantage },
    exactRoundIDs.length > 0,
  )
  const discover = useDiscoverPath(testId)
  const rounds = useMemo(() => {
    const byID = new Map<string, PathSnapshot>()
    for (const round of [...(history.data ?? []), ...(linkedHistory.data ?? [])]) {
      byID.set(round.id, round)
    }
    return Array.from(byID.values()).sort(
      (left, right) => Date.parse(right.observed_at) - Date.parse(left.observed_at),
    )
  }, [history.data, linkedHistory.data])
  const selectedRound =
    (requestedRoundID ? rounds.find((round) => round.id === requestedRoundID) : undefined) ??
    rounds[0]
  const comparisonRound = requestedComparisonID
    ? rounds.find((round) => round.id === requestedComparisonID && round.id !== selectedRound?.id)
    : undefined
  // Until it is known who traced this test, there is no telling whose path this would be. A server
  // that cannot say is no reason to keep the path back.
  const askingWho = vantages.isPending && vantages.failureCount === 0
  const displayedPath = askingWho ? undefined : (selectedRound?.path ?? path.data)
  // The target of a test between agents is an ID. What reads the path aloud needs its name.
  const namedPath = displayedPath && {
    ...displayedPath,
    target: peerName ?? targetLabel ?? displayedPath.target,
  }
  // The graph follows a time pinned by a link, else the selected round.
  const overlayAt = view.at ?? (requestedRoundID ? selectedRound?.observed_at : undefined)
  // The same read the graph makes (react-query shares it): a copied link
  // pins the rounds on screen and leaves out a vantage the test no longer has.
  // api-error-covered: overlay — PathOverlayView renders this same read's error; a failed read here only leaves a copied link unpinned
  const overlay = usePathOverlay(pathView === 'topology' ? testId : undefined, overlayAt)
  // The control plane's latest path joined to the tenant's own entities: the
  // identity card reads it, and so does the graph, whichever vantage the page
  // reads its rounds from. An agent test has no control-plane path.
  const pathEntities = usePathEntities(
    testId,
    tenant.id,
    permissions.includes('entities.read') &&
      Boolean(displayedPath) &&
      !isAgentTest &&
      (vantage === controlPlaneVantage || pathView === 'topology'),
    permissions.includes('metrics.read'),
    { from: pivotContext.from, to: pivotContext.to },
  )
  const currentEntities = useMemo(
    () => (pathEntities.data?.status === 'current' ? pathEntities.data.items : []),
    [pathEntities.data],
  )
  const ownedIDs = useMemo(() => ownedEntityIDs(currentEntities), [currentEntities])
  // api-error-covered: entityNames — a name that does not load leaves the device shown by its ID
  const entityNames = useCanonicalEntityLabels(
    tenant.id,
    pathEntities.data?.context_id ?? '',
    ownedIDs,
  )
  const owned = useMemo(
    () => ownedInterfaces(currentEntities, entityNames),
    [currentEntities, entityNames],
  )
  const canAssignPathContext =
    permissions.includes('entities.read') && permissions.includes('agent.write')
  const contexts = useEntityContexts(tenant.id, canAssignPathContext)
  const assignPathContext = useAssignPathTestContext(tenant.id, testId)
  const [pathContextSelection, setPathContextSelection] = useState<{
    tenantID: string
    testID: string
    value: string
  } | null>(null)
  // A tenant switch can render once before effects run. Only a selection
  // made for this exact tenant/test may authorize a context assignment.
  const pathContextChoice =
    pathContextSelection?.tenantID === tenant.id && pathContextSelection.testID === testId
      ? pathContextSelection.value
      : ''
  const contextOptions = useMemo(() => {
    const known = (contexts.data?.pages ?? []).flatMap((page) =>
      page.items.map((item) => ({
        value: item.context_id,
        label: `${item.site_label} / ${item.vrf_label}`,
      })),
    )
    const current = pathEntities.data?.context_id
    if (current && !known.some((item) => item.value === current)) {
      known.unshift({ value: current, label: `Current context ${current}` })
    }
    return known
  }, [contexts.data, pathEntities.data?.context_id])
  useEffect(() => {
    if (
      (pathEntities.data?.status === 'current' || pathEntities.data?.status === 'awaiting_trace') &&
      pathEntities.data.context_id
    ) {
      setPathContextSelection({
        tenantID: tenant.id,
        testID: testId ?? '',
        value: pathEntities.data.context_id,
      })
    }
  }, [tenant.id, testId, pathEntities.data?.status, pathEntities.data?.context_id])
  const pathNodes = useMemo(
    () => (displayedPath ? layoutPath(displayedPath).nodes : []),
    [displayedPath],
  )
  const calm = displayedPath ? nothingStandsOut(displayedPath) : false
  // The two ends of a test between agents lead to different targets, so there is nothing to compare.
  const places = isAgentTest ? undefined : comparePlaces(overlay.data?.items ?? [])
  const worst = useMemo(
    () => (displayedPath ? worstPathNode(displayedPath) : undefined),
    [displayedPath],
  )
  const requestedNodeID =
    pivotContext.selection?.kind === 'entity' ? pivotContext.selection.id : undefined
  const selected = requestedNodeID
    ? (pathNodes.find((node) => node.id === requestedNodeID) ?? null)
    : null
  const [nodeDetailOpen, setNodeDetailOpen] = useState(Boolean(requestedNodeID))
  const incidents = useIncidents(Boolean(testId))
  // api-error-covered: ofTest — those that name the target are shown without it
  const ofTest = useIncidentsOfTest(testId)
  const changes = useChanges(Boolean(testId))
  const contextIncident = pivotContext.incidentId
    ? incidents.data?.find((incident) => incident.id === pivotContext.incidentId)
    : undefined

  const sharedPathContext = useMemo(() => {
    const filters = { ...pivotContext.filters }
    delete filters.path_round
    delete filters.compare_round
    if (testId) filters.path_test = testId
    if (selectedRound) filters.path_round = selectedRound.id
    if (comparisonRound) filters.compare_round = comparisonRound.id

    const observed = [selectedRound?.observed_at, comparisonRound?.observed_at]
      .filter((value): value is string => Boolean(value))
      .sort()
    return {
      ...pivotContext,
      filters,
      from: pivotContext.from ?? observed[0],
      to: pivotContext.to ?? observed.at(-1),
      selection: selected ? { kind: 'entity' as const, id: selected.id } : undefined,
      returnTo: '/path',
    }
  }, [comparisonRound, pivotContext, selected, selectedRound, testId])
  const shareQuery = useMemo(() => {
    const items = overlay.data?.items ?? []
    const shown = view.graph.show
    const show =
      shown === 'all' || !overlay.isSuccess || items.some((i) => i.vantage === shown)
        ? shown
        : 'all'
    return writePathView(new URLSearchParams(), {
      ...view,
      graph: { ...view.graph, show },
      // Whoever opens the link may start from another vantage, so it names this one.
      vantage: vantage === controlPlaneVantage && vantage === defaultVantage ? undefined : vantage,
      // A link opened later shows the rounds on screen now, not newer ones.
      at: view.at ?? (requestedRoundID ? undefined : latestTime(items.map((i) => i.observed_at))),
    }).toString()
  }, [defaultVantage, overlay.data, overlay.isSuccess, requestedRoundID, vantage, view])
  const evidenceTarget = displayedPath?.target ?? test?.target
  const clockFrom = sharedPathContext.from
  const clockTo = sharedPathContext.to
  const relatedIncidents = useMemo(() => {
    const about = (incident: Incident) =>
      Boolean(evidenceTarget) &&
      (incident.target === evidenceTarget ||
        incident.prefix === evidenceTarget ||
        incident.signals?.some(
          (signal) => signal.target === evidenceTarget || signal.prefix === evidenceTarget,
        ))
    // An incident may have the name of a cause. What counts is whether this test raised an alarm in it,
    // or whether somebody came here from it.
    const own = new Set((ofTest.data ?? []).map((incident) => incident.id))
    return (incidents.data ?? [])
      .filter(
        (incident) =>
          incident.id === pivotContext.incidentId ||
          ((own.has(incident.id) || about(incident)) &&
            overlapsTimeWindow(incident.started_at, incident.last_seen_at, clockFrom, clockTo)),
      )
      .slice(0, 5)
  }, [clockFrom, clockTo, evidenceTarget, incidents.data, ofTest.data, pivotContext.incidentId])
  const relatedChanges = useMemo(
    () =>
      (changes.data ?? [])
        .filter(
          (change) =>
            Boolean(evidenceTarget) &&
            (change.target === evidenceTarget || change.prefix === evidenceTarget) &&
            inTimeWindow(change.occurred_at, clockFrom, clockTo),
        )
        .slice(0, 5),
    [changes.data, clockFrom, clockTo, evidenceTarget],
  )

  useEffect(() => {
    const unknownTest = Boolean(
      tests.data && chosen && !tests.data.some((candidate) => candidate.id === chosen),
    )
    const unknownNode = Boolean(displayedPath && requestedNodeID && !selected)
    if (unknownTest || unknownNode || (parsedPivot.hasContract && !parsedPivot.referencesValid)) {
      const filters = { ...pivotContext.filters }
      if (unknownTest) delete filters.path_test
      writeParams(
        (current) =>
          replacePivotContext(current, { ...pivotContext, filters, selection: undefined }),
        { replace: true },
      )
    }
  }, [
    chosen,
    parsedPivot.hasContract,
    parsedPivot.referencesValid,
    displayedPath,
    pivotContext,
    requestedNodeID,
    selected,
    tests.data,
    writeParams,
  ])

  useEffect(() => {
    if (
      requestedRoundIDs.length === 0 ||
      !history.isSuccess ||
      (exactRoundIDs.length > 0 && !linkedHistory.isSuccess)
    )
      return
    const authorized = new Set(rounds.map((round) => round.id))
    const filters = { ...pivotContext.filters }
    let changed = false
    if (requestedRoundID && !authorized.has(requestedRoundID)) {
      delete filters.path_round
      changed = true
    }
    if (requestedComparisonID && !authorized.has(requestedComparisonID)) {
      delete filters.compare_round
      changed = true
    }
    if (changed) {
      writeParams((current) => replacePivotContext(current, { ...pivotContext, filters }), {
        replace: true,
      })
    }
  }, [
    exactRoundIDs.length,
    history.isSuccess,
    linkedHistory.isSuccess,
    pivotContext,
    requestedComparisonID,
    requestedRoundID,
    requestedRoundIDs.length,
    rounds,
    writeParams,
  ])

  useEffect(() => setCopiedLink(false), [shareQuery, sharedPathContext])

  // A vantage the tenant's list does not have is dropped from the link, the
  // way a foreign round is: the page fails closed to its default vantage.
  useEffect(() => {
    if (!view.vantage || !vantages.data || vantages.data.some((v) => v.vantage === view.vantage))
      return
    writeParams(
      (current) => writePathView(current, { ...readPathView(current), vantage: undefined }),
      { replace: true },
    )
  }, [vantages.data, view.vantage, writeParams])

  /** Rewrites the view in the address without a history entry. */
  function changeView(update: (current: PathView) => PathView) {
    writeParams((current) => writePathView(current, update(readPathView(current))), {
      replace: true,
    })
  }

  /** Reads another vantage's rounds. Rounds belong to the vantage that traced
   * them, and the reader is exploring now, so a pinned time goes too. */
  function chooseVantage(next: string) {
    const filters = { ...pivotContext.filters }
    delete filters.path_round
    delete filters.compare_round
    writeParams((current) =>
      writePathView(replacePivotContext(current, { ...pivotContext, filters }), {
        ...readPathView(current),
        vantage: next === defaultVantage ? undefined : next,
        at: undefined,
      }),
    )
  }

  function chooseTest(id: string) {
    const filters: Record<string, string> = { ...pivotContext.filters, path_test: id }
    delete filters.path_round
    delete filters.compare_round
    delete filters.path_target
    delete filters.path_source_evidence
    // A vantage, a shown vantage, opened networks and a pinned time belong to
    // the old test; the reader's other choices carry over.
    writeParams((current) => {
      const kept = readPathView(current)
      return writePathView(
        replacePivotContext(current, { ...pivotContext, filters, selection: undefined }),
        {
          ...kept,
          graph: { ...kept.graph, show: 'all', open: [] },
          vantage: undefined,
          at: undefined,
        },
      )
    })
  }

  function chooseRound(round: PathSnapshot) {
    const filters: Record<string, string> = {
      ...pivotContext.filters,
      path_round: round.id,
    }
    if (testId) filters.path_test = testId
    if (filters.compare_round === round.id) delete filters.compare_round
    // A chosen round sets the graph's time; a time pinned by a link goes.
    writeParams((current) =>
      writePathView(replacePivotContext(current, { ...pivotContext, filters }), {
        ...readPathView(current),
        at: undefined,
      }),
    )
  }

  function chooseComparison(id?: string) {
    const filters = { ...pivotContext.filters }
    if (testId) filters.path_test = testId
    if (selectedRound) filters.path_round = selectedRound.id
    if (id) filters.compare_round = id
    else delete filters.compare_round
    writeParams((current) => replacePivotContext(current, { ...pivotContext, filters }))
  }

  function selectNode(node: VizNode) {
    setNodeDetailOpen(true)
    writeParams((current) =>
      replacePivotContext(current, {
        ...pivotContext,
        selection: { kind: 'entity', id: node.id },
      }),
    )
  }

  function closeNode() {
    setNodeDetailOpen(false)
  }

  // The all-vantage graph has its own details panel; selecting a responder
  // there selects it on this page too (hop table, shared link), without the
  // dialog.
  function selectGraphHop(ip: string | null) {
    const node = ip ? pathNodes.find((n) => n.ip === ip) : undefined
    setNodeDetailOpen(false)
    writeParams((current) =>
      replacePivotContext(current, {
        ...pivotContext,
        selection: node ? { kind: 'entity', id: node.id } : undefined,
      }),
    )
  }

  function runDiscover() {
    // A discovery traces from the control plane; show what it found.
    if (vantage !== controlPlaneVantage) chooseVantage(controlPlaneVantage)
    discover.mutate(undefined, {
      onSuccess: () => push({ tone: 'success', title: 'Path discovered' }),
      onError: (e) => push({ tone: 'danger', title: 'Discovery failed', message: e.message }),
    })
  }

  const copyStablePathLink = useCallback(() => {
    // Built when copied, so the link's references last their full window, and
    // under the app's own path (/ui), where the server serves the page.
    const stableURL = new URL(
      appPath(pivotHref(`/path?${shareQuery}`, sharedPathContext)),
      window.location.origin,
    ).toString()
    if (!navigator.clipboard) {
      setCopiedLink(true)
      return
    }
    void navigator.clipboard
      .writeText(stableURL)
      .then(() => {
        setCopiedLink(true)
        push({ tone: 'success', title: 'Link copied', message: 'It opens this view.' })
      })
      .catch(() =>
        push({ tone: 'danger', title: 'Copy failed', message: 'Clipboard access was denied.' }),
      )
  }, [push, shareQuery, sharedPathContext])

  useEffect(() => {
    const requested = params.get('task') === 'copy-stable-link'
    if (!requested) {
      autoCopyHandled.current = false
      return
    }
    if (autoCopyHandled.current || !selectedRound) return
    autoCopyHandled.current = true
    writeParams(
      (current) => {
        current.delete('task')
        return current
      },
      { replace: true },
    )
    copyStablePathLink()
  }, [copyStablePathLink, params, selectedRound, writeParams])

  const topologyLink = displayedPath
    ? pivotHref('/topology', {
        ...pivotContext,
        filters: { ...pivotContext.filters, ...(testId ? { path_test: testId } : {}) },
        selection: worst
          ? {
              kind: 'entity',
              id: `${worst.isDestination ? 'host' : 'hop'}:${worst.ip}`,
            }
          : undefined,
        returnTo: '/path',
      })
    : '/topology'

  return (
    <Page
      title="Path & Topology"
      subtitle="The way that traffic takes to a target, hop by hop, and where it slows down or gets lost."
      actions={
        tests.data && tests.data.length > 0 ? (
          <div className={styles.toolbar}>
            <Select
              label="Test"
              className={styles.testSelect}
              value={testId ?? ''}
              onChange={(e) => chooseTest(e.target.value)}
              options={(tests.data ?? []).map((t) => ({ value: t.id, label: t.name }))}
            />
            <Select
              label={t('path.vantage.select')}
              className={styles.testSelect}
              value={vantage}
              onChange={(e) => chooseVantage(e.target.value)}
              options={(vantages.isError || !vantages.data
                ? [{ vantage: controlPlaneVantage, label: 'Control plane' }]
                : vantages.data
              ).map((v) => ({
                value: v.vantage,
                label: askingWho
                  ? 'Loading…'
                  : v.vantage === controlPlaneVantage
                    ? t('path.vantage.optionControlPlane')
                    : v.direction
                      ? `${v.agent_name ?? v.vantage} → ${v.peer_agent_name ?? v.peer_agent_id ?? ''}`
                      : t('path.vantage.optionAgent', { name: v.agent_name ?? v.vantage }),
              }))}
            />
            {vantages.isError ? (
              <span role="status" className="text-caption text-muted-foreground">
                {t('path.vantage.listUnavailable')}
              </span>
            ) : null}
            {tests.hasNextPage ? (
              <Button
                variant="secondary"
                onClick={() => {
                  void tests.fetchNextPage()
                }}
                disabled={tests.isFetchingNextPage}
              >
                {tests.isFetchingNextPage ? 'Loading…' : 'Load more tests'}
              </Button>
            ) : null}
            {isAgentTest ? null : (
              <Button
                variant="primary"
                onClick={runDiscover}
                disabled={discover.isPending || !testId}
              >
                <Icon name="path" size={16} />{' '}
                {discover.isPending ? 'Discovering…' : 'Discover path'}
              </Button>
            )}
          </div>
        ) : null
      }
    >
      {tests.isPending ? (
        <Card>
          <CardBody>
            <LoadingState label="Loading tests…" />
          </CardBody>
        </Card>
      ) : tests.isError ? (
        <Card>
          <CardBody>
            <ErrorState description="Could not load tenant tests for path discovery." />
          </CardBody>
        </Card>
      ) : !tests.data || tests.data.length === 0 ? (
        <Card>
          <CardBody>
            <EmptyState
              icon="path"
              title="No tests yet"
              description="Create a test on the Targets page, then discover its network path here."
              preview={<FirstRunPreview />}
            />
          </CardBody>
        </Card>
      ) : (
        <>
          {displayedPath ? (
            <section className={styles.worst} aria-label="Path triage summary">
              {calm ? (
                <>
                  <strong>
                    {places ? 'No fault, but one way is longer' : 'Nothing stands out'}
                  </strong>
                  <span>
                    {`No hop loses packets, and none adds ${SLOW_LINK_MS} ms or more to the way.`}
                  </span>
                  {places ? <span>{placesInWords(places)}</span> : null}
                </>
              ) : (
                <>
                  <span className={styles.triageLabel}>Worst hop</span>
                  <strong>
                    {worst ? `Hop ${worst.ttl} · ${worst.branchLabel}` : 'No responder'}
                  </strong>
                  <span>
                    {worst
                      ? worst.node?.forwarding_loss_ratio !== undefined
                        ? `${worst.ip} · ${Math.round(worst.node.forwarding_loss_ratio * 100)}% forwarding loss · ${worst.node.rtt_min_ms} ms min`
                        : `${worst.ip} · ${Math.round(worst.lossRatio * 100)}% loss · ${worst.node?.rtt_avg_ms ?? 0} ms avg`
                      : 'No hop evidence'}
                  </span>
                </>
              )}
              <div className={styles.nextActions}>
                {worst && !calm ? (
                  <Button size="sm" variant="primary" onClick={() => selectNode(worst)}>
                    Inspect worst hop
                  </Button>
                ) : null}
                <Link to={topologyLink}>Open in Topology</Link>
              </div>
            </section>
          ) : null}

          <div className={pathView === 'topology' ? styles.gridWide : styles.grid}>
            <Card className={styles.graphCard}>
              <CardHeader
                title={
                  !test || askingWho
                    ? 'Path'
                    : back
                      ? `Paths between agent ${back.peer_agent_name} and agent ${back.agent_name}`
                      : `Path to ${targetLabel}`
                }
                actions={
                  displayedPath ? (
                    displayedPath.destination_reached ? (
                      <StatusDot tone="success" label="Destination reached" />
                    ) : (
                      <StatusDot tone="warning" label="Incomplete" />
                    )
                  ) : null
                }
              />
              <CardBody>
                {discover.isPending || askingWho || (path.isPending && !displayedPath) ? (
                  <LoadingState label="Discovering path…" />
                ) : path.isError && !displayedPath ? (
                  <ErrorState description={path.error?.message ?? 'Could not load the path.'} />
                ) : !displayedPath && isAgentTest && vantage === controlPlaneVantage ? (
                  <EmptyState
                    icon="path"
                    title="No agent has traced this test yet"
                    description="The agents this test names trace it every path interval (five minutes by default) once path.enabled is on in their configuration."
                  />
                ) : !displayedPath && vantage !== controlPlaneVantage ? (
                  <EmptyState
                    icon="path"
                    title={t('path.vantage.agentEmptyTitle', { name: vantageName })}
                    description={t('path.vantage.agentEmptyBody')}
                  />
                ) : !displayedPath ? (
                  <EmptyState
                    icon="path"
                    title="No path discovered yet"
                    description="Run a discovery to map the route to this target."
                    action={
                      <Button variant="primary" onClick={runDiscover} disabled={discover.isPending}>
                        Discover path
                      </Button>
                    }
                    preview={<TopologyPreview />}
                  />
                ) : (
                  <>
                    {/* The TTL topology stays primary; the profile is the
                        "where does it get slow" secondary read of the SAME
                        nodes (shared layout ids, shared selection). */}
                    <div className={styles.viewSwitch} role="group" aria-label="Path view">
                      <Button
                        size="sm"
                        variant={pathView === 'topology' ? 'primary' : 'secondary'}
                        aria-pressed={pathView === 'topology'}
                        onClick={() => changeView((current) => ({ ...current, panel: 'topology' }))}
                      >
                        Topology
                      </Button>
                      <Button
                        size="sm"
                        variant={pathView === 'profile' ? 'primary' : 'secondary'}
                        aria-pressed={pathView === 'profile'}
                        onClick={() => changeView((current) => ({ ...current, panel: 'profile' }))}
                      >
                        Latency profile
                      </Button>
                      <Button
                        size="sm"
                        variant={pathView === 'geo' ? 'primary' : 'secondary'}
                        aria-pressed={pathView === 'geo'}
                        onClick={() => changeView((current) => ({ ...current, panel: 'geo' }))}
                      >
                        Geography
                      </Button>
                    </div>
                    {pathView === 'topology' ? (
                      testId ? (
                        // Every vantage on one graph, with its own legend and
                        // details (DPR-182: one key per picture). It follows the
                        // round selected below, and falls back to this page's
                        // path when the overlay has nothing to draw.
                        <PathOverlayView
                          testId={testId}
                          target={between ?? targetLabel ?? displayedPath.target}
                          options={view.graph}
                          onOptionsChange={(graph) =>
                            changeView((current) => ({ ...current, graph }))
                          }
                          onCopyLink={copyStablePathLink}
                          testName={test?.name}
                          linkCopied={copiedLink}
                          owned={owned}
                          at={overlayAt}
                          fallback={{
                            vantage,
                            label: vantage === controlPlaneVantage ? 'Control plane' : vantageName,
                            round_id: selectedRound?.id ?? 'latest',
                            observed_at: selectedRound?.observed_at ?? '',
                            path: displayedPath,
                          }}
                          selectedIp={selected?.ip}
                          onSelectHop={selectGraphHop}
                          onFocusVantage={chooseVantage}
                          rounds={rounds}
                          selectedRoundId={selectedRound?.id}
                          onSelectRound={chooseRound}
                        />
                      ) : null
                    ) : pathView === 'profile' ? (
                      <PathProfile
                        path={namedPath ?? displayedPath}
                        selectedId={selected?.id}
                        onSelect={selectNode}
                      />
                    ) : (
                      <Suspense fallback={<LoadingState label="Loading the geographic view…" />}>
                        <PathGeoView
                          path={namedPath ?? displayedPath}
                          selectedId={selected?.id}
                          onSelect={selectNode}
                        />
                      </Suspense>
                    )}
                  </>
                )}
              </CardBody>
            </Card>

            <div className={styles.side} hidden={pathView === 'topology'}>
              {displayedPath && pathView !== 'topology' ? (
                <>
                  <LossByHop path={displayedPath} selectedId={selected?.id} onSelect={selectNode} />
                  <Card>
                    <CardBody>
                      <dl className={styles.summary}>
                        <div>
                          <dt>Hops</dt>
                          <dd>{displayedPath.hops.length}</dd>
                        </div>
                        <div>
                          <dt>Responders</dt>
                          <dd>{pathNodes.length - 1}</dd>
                        </div>
                        <div>
                          <dt>Selected</dt>
                          <dd>
                            {selected ? `${selected.branchLabel} · hop ${selected.ttl}` : 'none'}
                          </dd>
                        </div>
                      </dl>
                    </CardBody>
                  </Card>
                </>
              ) : null}
            </div>
          </div>

          {displayedPath ? (
            <section className={styles.triage} aria-label="About this path">
              <div>
                <span className={styles.triageLabel}>Selected path</span>
                <strong>
                  {test?.name ?? 'Test'} → {peerName ? `agent ${peerName}` : displayedPath.target}
                </strong>
                <span>
                  <Badge tone="neutral">{displayedPath.mode}</Badge>{' '}
                  {displayedPath.destination_reached
                    ? 'destination reached'
                    : 'destination not reached'}
                </span>
                <span>Looking at a path never changes the network.</span>
              </div>
              <div>
                <span className={styles.triageLabel}>Scope / time</span>
                <strong>
                  Current tenant ·{' '}
                  {displayedPath.trace_count > 0
                    ? `${displayedPath.trace_count} merged flows`
                    : 'Flow count unknown'}
                </strong>
                {displayedPath.trace_count === 0 && (
                  <span>Discover the path again to record the flow count.</span>
                )}
                <span data-path-vantage={displayedPath.vantage ?? 'unknown'}>
                  {displayedPath.vantage === 'control_plane'
                    ? t('path.vantage.controlPlane')
                    : displayedPath.vantage?.startsWith('agent:')
                      ? t('path.vantage.agent', { name: vantageName })
                      : t('path.vantage.unknown')}
                </span>
                {displayedPath.inferred_mpls?.map((segment) => (
                  <span key={`${segment.ttl}-${segment.from}-${segment.to}`}>
                    {t('path.mpls.inferred', {
                      from: segment.ttl,
                      to: segment.ttl + 1,
                      fromTTL: segment.from_quoted_ttl,
                      toTTL: segment.to_quoted_ttl,
                    })}
                  </span>
                ))}
                <span>
                  {selectedRound ? (
                    <>
                      Round <DateTime value={selectedRound.observed_at} />
                    </>
                  ) : pivotContext.from && pivotContext.to ? (
                    <>
                      <DateTime value={pivotContext.from} /> – <DateTime value={pivotContext.to} />
                    </>
                  ) : (
                    'Latest stored discovery'
                  )}
                </span>
                {contextIncident ? (
                  <span>
                    From the incident:{' '}
                    <Link to={`/incidents?incident=${encodeURIComponent(contextIncident.id)}`}>
                      {contextIncident.title}
                    </Link>
                  </span>
                ) : null}
              </div>
              <div>
                <span className={styles.triageLabel}>{t('path.fidelity.title')}</span>
                <strong>
                  {displayedPath.measurement_fidelity?.hop_visibility === 'full'
                    ? t('path.fidelity.visibility.full')
                    : displayedPath.measurement_fidelity?.hop_visibility === 'destination_only'
                      ? t('path.fidelity.visibility.destinationOnly')
                      : displayedPath.measurement_fidelity
                        ? t('path.fidelity.visibility.mixed')
                        : t('path.fidelity.visibility.unknown')}
                </strong>
                <span>
                  <Badge
                    tone={
                      displayedPath.measurement_fidelity?.hop_visibility === 'full'
                        ? 'success'
                        : displayedPath.measurement_fidelity
                          ? 'warning'
                          : 'neutral'
                    }
                  >
                    {displayedPath.measurement_fidelity
                      ? t(
                          fidelityAcquisitionLabels[
                            displayedPath.measurement_fidelity.acquisition_mode
                          ],
                        )
                      : t('path.fidelity.acquisition.unavailable')}
                  </Badge>
                </span>
                <span>
                  {displayedPath.measurement_fidelity
                    ? t('path.fidelity.timestamps', {
                        timing: t(
                          fidelityTimingLabels[displayedPath.measurement_fidelity.timing_source],
                        ),
                        kernel: t(
                          displayedPath.measurement_fidelity.kernel_timestamping
                            ? 'path.fidelity.timestampState.on'
                            : 'path.fidelity.timestampState.off',
                        ),
                        hardware: t(
                          displayedPath.measurement_fidelity.hardware_timestamping
                            ? 'path.fidelity.timestampState.on'
                            : 'path.fidelity.timestampState.off',
                        ),
                      })
                    : t('path.fidelity.unknownDetail')}
                </span>
              </div>
            </section>
          ) : null}

          {/* Routing-context identity is resolved from the control plane's rounds. */}
          {displayedPath &&
          permissions.includes('entities.read') &&
          vantage === controlPlaneVantage ? (
            <Card data-path-entities>
              <CardHeader
                title="Current path identity"
                description="A path traced after context assignment is joined to current evidence. Earlier rounds remain raw history."
              />
              <CardBody>
                {canAssignPathContext ? (
                  <div className={styles.toolbar}>
                    {contexts.isError ? (
                      <ErrorState description="Could not load tenant routing contexts for this path test." />
                    ) : null}
                    <Select
                      label="Routing context for this test"
                      value={pathContextChoice}
                      onChange={(event) =>
                        setPathContextSelection({
                          tenantID: tenant.id,
                          testID: testId ?? '',
                          value: event.target.value,
                        })
                      }
                      options={contextOptions}
                    />
                    <Button
                      disabled={
                        !testId ||
                        !pathContextChoice ||
                        assignPathContext.isPending ||
                        contexts.isError
                      }
                      onClick={() =>
                        assignPathContext.mutate(pathContextChoice, {
                          onSuccess: () =>
                            push({ tone: 'success', title: 'Path context assigned' }),
                          onError: (error) =>
                            push({
                              tone: 'danger',
                              title: 'Path context assignment failed',
                              message: error.message,
                            }),
                        })
                      }
                    >
                      Assign context
                    </Button>
                    {contexts.hasNextPage ? (
                      <Button
                        variant="secondary"
                        disabled={contexts.isFetchingNextPage}
                        onClick={() => {
                          void contexts.fetchNextPage()
                        }}
                      >
                        Load more contexts
                      </Button>
                    ) : null}
                  </div>
                ) : null}
                {pathEntities.isPending ? (
                  <LoadingState label="Resolving path responders…" />
                ) : pathEntities.isError ? (
                  <ErrorState description="Path identities are unavailable with the current evidence permissions." />
                ) : pathEntities.data?.status === 'unbound' ? (
                  <EmptyState
                    icon="path"
                    title="Routing context not assigned"
                    description="An operator must bind this test to a site and VRF before a responder IP can be matched to a canonical entity."
                  />
                ) : pathEntities.data?.status === 'awaiting_trace' ? (
                  <EmptyState
                    icon="path"
                    title="Run a new path discovery"
                    description="This test has a routing context, but its saved traces started before that assignment. Discover the path again to resolve current responders."
                  />
                ) : (
                  <>
                    <p>
                      Context <code>{pathEntities.data?.context_id}</code> ·{' '}
                      {pathEntities.data?.items.length ?? 0} responders
                      {pathEntities.data?.truncated ? ' · bounded result' : ''}
                    </p>
                    <Table<PathEntityHop>
                      caption="Latest path responders and current canonical identity"
                      columns={[
                        { key: 'hop', header: 'Hop', render: (row) => row.ttl },
                        {
                          key: 'ip',
                          header: 'Responder IP',
                          render: (row) => <code>{row.ip}</code>,
                        },
                        {
                          key: 'health',
                          header:
                            pivotContext.from || pivotContext.to
                              ? 'Selected interval interface health'
                              : 'Latest path interface health',
                          render: (row) =>
                            row.health ? (
                              <PathInterfaceHealthView
                                health={row.health}
                                onCreateAlert={
                                  testId &&
                                  row.health.interface_id &&
                                  permissions.includes('alert.write')
                                    ? (metric) =>
                                        setAlertSource({
                                          tenantID: tenant.id,
                                          testID: testId,
                                          input: {
                                            test_id: testId,
                                            interface_id: row.health!.interface_id!,
                                            metric: metric as AlertPathHealthSourceInput['metric'],
                                          },
                                        })
                                    : undefined
                                }
                              />
                            ) : (
                              'Not requested without metrics.read'
                            ),
                        },
                        {
                          key: 'identity',
                          header: 'Current identity',
                          render: (row) => (
                            <>
                              <Badge
                                tone={row.resolution.status === 'resolved' ? 'success' : 'warning'}
                              >
                                {row.resolution.status}
                              </Badge>{' '}
                              {row.resolution.entity_id &&
                              entityNames.get(row.resolution.entity_id) ? (
                                <>{entityNames.get(row.resolution.entity_id)} </>
                              ) : null}
                              {row.resolution.entity_id ? (
                                <code>{row.resolution.entity_id}</code>
                              ) : null}
                            </>
                          ),
                        },
                      ]}
                      rows={pathEntities.data?.items ?? []}
                      maxRows={pathEntities.data?.items.length ?? 0}
                      rowKey={(row) => `${row.ttl}:${row.ip}`}
                      empty="No responder address was observed."
                    />
                  </>
                )}
              </CardBody>
            </Card>
          ) : null}

          {displayedPath ? (
            <Card>
              <CardHeader
                title="Path history & comparison"
                description="Scrub immutable discovery rounds, then compare responders and measurements side by side."
                actions={
                  selectedRound ? (
                    <Button size="sm" variant="secondary" onClick={copyStablePathLink}>
                      {copiedLink ? 'Stable link copied' : 'Copy stable path link'}
                    </Button>
                  ) : null
                }
              />
              <CardBody>
                {history.isPending ||
                (exactRoundIDs.length > 0 && linkedHistory.isPending && rounds.length === 0) ? (
                  <LoadingState label="Loading path history…" />
                ) : history.isError ||
                  (exactRoundIDs.length > 0 && linkedHistory.isError && rounds.length === 0) ? (
                  <ErrorState description="Could not load tenant-scoped path history." />
                ) : rounds.length === 0 ? (
                  <EmptyState
                    icon="path"
                    title="No path rounds in this time window"
                    description="Adjust the shared clock or run a fresh discovery."
                  />
                ) : (
                  <PathHistoryPanel
                    rounds={rounds}
                    selected={selectedRound}
                    comparison={comparisonRound}
                    onSelect={chooseRound}
                    onCompare={chooseComparison}
                  />
                )}
              </CardBody>
            </Card>
          ) : null}

          {displayedPath ? (
            <Card>
              <CardHeader
                title="Incident & change overlays"
                description="What went wrong or was changed while these rounds were traced."
              />
              <CardBody className={styles.evidenceGrid}>
                {incidents.isPending || changes.isPending ? (
                  <LoadingState label="Loading correlated evidence…" />
                ) : incidents.isError || changes.isError ? (
                  <ErrorState description="Could not load incident and change overlays for this path." />
                ) : (
                  <>
                    <section aria-labelledby="path-incidents-heading">
                      <h3 id="path-incidents-heading">Incidents</h3>
                      {relatedIncidents.length > 0 ? (
                        <ul className={styles.evidenceList}>
                          {relatedIncidents.map((incident) => (
                            <li key={incident.id}>
                              <div>
                                <Badge tone={severityTone(incident.severity)}>
                                  {incident.severity}
                                </Badge>
                                <DateTime value={incident.last_seen_at} />
                              </div>
                              <Link
                                to={pivotHref('/incidents', {
                                  ...sharedPathContext,
                                  incidentId: incident.id,
                                })}
                              >
                                Open incident evidence: {incident.title || incident.id}
                              </Link>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className={styles.noEvidence}>No matching incident in this window.</p>
                      )}
                    </section>
                    <section aria-labelledby="path-changes-heading">
                      <h3 id="path-changes-heading">Changes</h3>
                      {relatedChanges.length > 0 ? (
                        <ul className={styles.evidenceList}>
                          {relatedChanges.map((change) => (
                            <li key={change.id}>
                              <div>
                                <Badge tone="info">{change.kind}</Badge>
                                <DateTime value={change.occurred_at} />
                              </div>
                              <Link
                                to={pivotHref('/explore', sharedPathContext, {
                                  template: 'deployments-before-incident',
                                  from: clockFrom,
                                  to: clockTo,
                                  filter: `id:${change.id}`,
                                })}
                              >
                                Open change evidence: {change.title || change.id}
                              </Link>
                              {change.routing ? (
                                <RoutingChangeMetadata reference={change.routing} />
                              ) : null}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className={styles.noEvidence}>No matching change in this window.</p>
                      )}
                    </section>
                  </>
                )}
              </CardBody>
            </Card>
          ) : null}

          {displayedPath ? (
            <Card>
              <CardHeader
                title="Exact hop data"
                description="Search and select every responder, including branches summarized out of the graph viewport."
              />
              <CardBody>
                <PathHopTable
                  path={namedPath ?? displayedPath}
                  selectedId={selected?.id}
                  onSelect={selectNode}
                  observedAt={selectedRound?.observed_at}
                />
              </CardBody>
            </Card>
          ) : null}
        </>
      )}

      <ExplainView
        surface="path"
        question={`Explain original polled interface observations on the latest owned path${test?.target ? ` to ${test.target}` : ''}. Cite original counters, intervals and assumptions; distinguish observed correlation from an established cause of path loss.`}
        subject={{
          path_test_id: testId,
          health_from: pivotContext.from,
          health_to: pivotContext.to,
          target: test?.target,
          node: selected?.id,
        }}
        pivotContext={pivotContext}
      />

      {alertSource?.tenantID === tenant.id && alertSource.testID === testId ? (
        <AlertPathHealthSourceDialog
          initialSource={alertSource.input}
          onClose={() => setAlertSource(null)}
        />
      ) : null}
      <NodeDetailModal node={nodeDetailOpen ? selected : null} onClose={closeNode} />
    </Page>
  )
}

/** agentTargetLabel names an agent test's target agent from its vantages. */
function agentTargetLabel(target: string | undefined, vantages: PathVantage[] | undefined) {
  const forward = vantages?.find((v) => v.direction === 'forward')
  const reverse = vantages?.find((v) => v.direction === 'reverse')
  const name = forward?.peer_agent_name ?? reverse?.agent_name
  return name ? `agent ${name}` : target
}
