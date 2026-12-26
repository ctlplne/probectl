// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo, useState, type ReactElement } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import styles from './dashboards.module.css'
import { SummaryButton } from './NotificationChannels'
import { Page } from './RoutePage'
import { CustomDashboardsCard } from './customDashboards/CustomDashboardsCard'
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ChartShell,
  DashboardPreview,
  EmptyState,
  ErrorState,
  HonestDataState,
  LoadingState,
  Select,
  Sparkline,
  Table,
  classifySurfaceTruth,
  type Column,
} from '../components'
import { flattenAgents, useAgents, type Agent } from '../api/agents'
import { useActiveAlerts, type ActiveAlert } from '../api/alerts'
import { useCompliance, type ComplianceCoverage, type RuleResult } from '../api/compliance'
import { costText, gib, usd, useCostSummary, wholeCost, type BudgetStatus } from '../api/cost'
import {
  useFlowAnomalies,
  useFlowCapacity,
  useFlowTop,
  type FlowAnomaly,
  type FlowTopRow,
} from '../api/planes'
import { useFlowSenders } from '../api/flowSenders'
import { useIncidents, severityTone, type Incident } from '../api/incidents'
import { latencyOf, useLatestResults, useResultsHistory, type LatestResult } from '../api/results'
import { isApiStatus } from '../api/client'
import { pct, useSLOs, type SLOStatus } from '../api/slos'
import { formatThreatConfidence, useDetections, type Detection } from '../api/threat'
import { useTests, type Test } from '../api/tests'
import { useTopology, type TopoEdge, type TopoNode } from '../api/topology'
import type { DashboardDefinition, DashboardPreset } from '../api/dashboardReporting'
import { useAuth } from '../auth/useAuth'
import { DateTime } from '../time/DateTime'
import { NowCard } from '../now/Now'
import { useI18n } from '../i18n/useI18n'
import {
  formatDecimal,
  formatInteger,
  formatMultiplier,
  formatRatioPercent,
  formatScaledBitRate,
  formatScaledBytes,
} from '../i18n/number'
import { agentTestSummary } from './agentTests'
import { DashboardReportingCard } from './DashboardReportingCard'
import { capacityLines, latencyLines, type Lines } from './dashboardLines'
import { TestLatency, TestStatus } from './TestHealthCells'
import {
  canonicalDashboardSearchParams,
  DASHBOARD_TIME_SCOPES,
  parseDashboardTimeScope,
  type DashboardTimeScope,
} from './dashboardTimeScope'
// Direct import (not the components barrel): uplot must ride only in lazy
// route chunks so the app-shell entry stays inside its bundle budget.
import { TimeSeries } from '../components/TimeSeries'
import { typeName } from './testForm'

function compact(n: number, locale: string): string {
  return formatInteger(n, locale)
}

function flowBytes(n: number, locale: string): string {
  return `${gib(n, locale)} GiB`
}

type MetricTone = 'success' | 'warning' | 'danger'

interface PlaneRow {
  id: string
  name: string
  status: string
  tone: MetricTone
  detail: string
  value: string
}

const EMPTY_TESTS: Test[] = []
const EMPTY_RESULTS: LatestResult[] = []
const EMPTY_FLOW_ANOMALIES: FlowAnomaly[] = []

function dashboardScopeAnchor(scope: DashboardTimeScope): Date {
  // A URL scope transition (including Back/Forward) starts one coordinated
  // relative clock. Subsequent query/render activity keeps that anchor stable.
  switch (scope) {
    case '15m':
    case '1h':
    case '6h':
    case '24h':
      return new Date()
  }
}

const troubleRank = (test: { health?: { state?: string } }) =>
  ['degraded', 'failing'].indexOf(test.health?.state ?? '')

export function DashboardsPage() {
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const { locale, t } = useI18n()
  const { tenant, user } = useAuth()
  const timeScope = parseDashboardTimeScope(searchParams)
  const canonicalSearch = canonicalDashboardSearchParams(searchParams, timeScope.value)
  const canonicalSearchString = canonicalSearch.toString()
  const currentSearchString = searchParams.toString()
  useEffect(() => {
    if (canonicalSearchString !== currentSearchString) {
      setSearchParams(canonicalSearch, { replace: true })
    }
  }, [canonicalSearch, canonicalSearchString, currentSearchString, setSearchParams])
  const tests = useTests()
  const agentsQuery = useAgents()
  const incidents = useIncidents()
  const alerts = useActiveAlerts()
  const results = useLatestResults()
  const flowTop = useFlowTop('pair', timeScope.value, 5, [], timeScope.bucket)
  const flowCapacity = useFlowCapacity(timeScope.value, timeScope.bucket)
  const flowAnomalies = useFlowAnomalies(timeScope.value, timeScope.bucket)
  const topology = useTopology()
  const cost = useCostSummary()
  const slos = useSLOs()
  const compliance = useCompliance()
  const detections = useDetections()
  const [preset, setPreset] = useState<DashboardPreset>('operator')
  const scopeTo = useMemo(() => dashboardScopeAnchor(timeScope.value), [timeScope.value])
  const scopeFrom = useMemo(
    () => new Date(scopeTo.getTime() - timeScope.durationMs),
    [scopeTo, timeScope.durationMs],
  )
  const timeScopeLabel = t(timeScope.labelKey)

  const testItems = tests.data ?? EMPTY_TESTS
  const enabledTests = testItems.filter((t) => t.enabled)
  const agents = flattenAgents(agentsQuery.data?.pages)
  const agentNames = new Map(agents.map((agent) => [agent.id, agent.name]))
  const onlineAgents = agents.filter((a) => a.status === 'online')
  const incidentItems = incidents.data ?? []
  const openIncidents = incidentItems.filter((i) => i.status === 'open')
  const activeAlerts = alerts.data?.items ?? []
  const latestResults = results.data?.items ?? EMPTY_RESULTS
  const successfulResults = latestResults.filter((r) => r.success).length
  const successRate = latestResults.length > 0 ? successfulResults / latestResults.length : 0
  const topFlows = flowTop.data?.items ?? []
  const flowTotal = topFlows.reduce((sum, row) => sum + row.bytes, 0)
  const capacityPoints = flowCapacity.data?.items ?? []
  const latestCapacity = capacityPoints[capacityPoints.length - 1]
  // api-error-covered: senders — without their names, routers go by their address
  const senders = useFlowSenders()
  const capacity = capacityLines(
    capacityPoints,
    (address) => senders.data?.items.find((sender) => sender.address === address)?.name,
  )
  const capacityTrend = capacityPoints.map((p) => p.bps)
  const anomalies = flowAnomalies.data?.items ?? EMPTY_FLOW_ANOMALIES
  const sloItems = slos.data?.items ?? []
  const burningSLOs = sloItems.filter((s) => s.burn_rates.some((b) => b.firing || b.burn > b.limit))
  const complianceItems = compliance.data?.items ?? []
  const complianceCoverage = compliance.data?.coverage
  const violations = complianceItems.filter((r) => r.verdict === 'violation')
  const nodes = topology.data?.nodes ?? []
  const edges = topology.data?.edges ?? []
  const serviceNodes = nodes.filter((n) => n.kind === 'service').length
  const asNodes = nodes.filter((n) => n.kind === 'as')
  const prefixNodes = nodes.filter((n) => n.kind === 'prefix')
  const deviceNodes = nodes.filter((n) => n.kind === 'device')
  const routingEdges = edges.filter((e) => e.kind === 'routing')
  const flowEdges = edges.filter((e) => e.kind === 'flow')
  const deviceEdges = edges.filter((e) => e.kind === 'device')
  const costSummary = cost.data?.summary
  const costTrend = (costSummary?.trend ?? []).map((p) => p.usd)
  const latencyTrend = latestResults.flatMap((result) => {
    const value = latencyOf(result)
    return value === undefined ? [] : [value]
  })
  // Real latency from /v1/results/history; an older control plane 404s and
  // the latest snapshot keeps the tile honest.
  const resultsHistory = useResultsHistory(timeScope.value)
  const resultsHistoryFailed = resultsHistory.isError && !isApiStatus(resultsHistory.error, 404)
  const measured = (items: LatestResult[]) => items.filter((r) => latencyOf(r) !== undefined)
  const historySamples = measured(resultsHistory.data?.items ?? [])
  // Honesty: history renders only when BOTH result surfaces agree the
  // collector is running — a not-running producer must surface its honest
  // state, never a chart assembled from a disagreeing source.
  const latencySamples =
    resultsHistory.data?.collector_running &&
    results.data?.collector_running &&
    historySamples.length >= 2
      ? historySamples
      : measured(latestResults)
  const testNames = new Map(testItems.map((test) => [test.id, test.name]))
  const latency = latencyLines(latencySamples, (id) => testNames.get(id), timeScope.value)
  const threatItems = detections.data?.items ?? []
  const criticalThreats = threatItems.filter((d) => d.severity === 'critical').length
  // What fails comes first, then what works badly: the table shows only a few.
  const activeTestRows = useMemo(
    () => [...testItems].sort((a, b) => troubleRank(b) - troubleRank(a)).slice(0, 6),
    [testItems],
  )
  const bgpRows = useMemo(
    () => bgpDashboardRows(routingEdges, asNodes, prefixNodes),
    [asNodes, prefixNodes, routingEdges],
  )
  const deviceRows = useMemo(
    () => deviceDashboardRows(deviceNodes, deviceEdges, agents, locale),
    [agents, deviceEdges, deviceNodes, locale],
  )
  const ebpfRows = useMemo(
    () => ebpfDashboardRows(flowEdges, anomalies, complianceCoverage, agents, locale),
    [agents, anomalies, complianceCoverage, flowEdges, locale],
  )
  const tenantHealthRows = useMemo(
    () =>
      tenantHealthDashboardRows({
        tenantID: tenant.id,
        userEmail: user.email,
        agents,
        topologyRunning: topology.data?.topology_running ?? false,
        costRunning: cost.data?.cost_running ?? false,
        complianceRunning: compliance.data?.compliance_running ?? false,
        detectionsRunning: detections.data?.detections_running ?? false,
        locale,
      }),
    [
      agents,
      compliance.data?.compliance_running,
      cost.data?.cost_running,
      detections.data?.detections_running,
      locale,
      tenant.id,
      topology.data?.topology_running,
      user.email,
    ],
  )
  const coverageLimitations = useMemo(() => {
    const gaps = [
      'Uninstrumented endpoints and traffic outside registered collectors are not observed.',
    ]
    if (agents.length === 0 || onlineAgents.length < agents.length) {
      gaps.push(`${agents.length - onlineAgents.length} registered collector(s) are not online.`)
    }
    if (!topology.data?.topology_running) gaps.push('Topology producer reports not running.')
    if (!cost.data?.cost_running) gaps.push('Cost producer reports not running or unpriced.')
    if (!detections.data?.detections_running)
      gaps.push('Threat detection producer reports not running.')
    return gaps
  }, [
    agents.length,
    cost.data?.cost_running,
    detections.data?.detections_running,
    onlineAgents.length,
    topology.data?.topology_running,
  ])
  const reportDefinition = useMemo<DashboardDefinition>(
    () => ({
      absolute_from: scopeFrom.toISOString(),
      absolute_to: scopeTo.toISOString(),
      provenance: [
        'Tenant-scoped probectl control-plane APIs',
        'PostgreSQL, topology, flow, cost, SLO, compliance, and detection read models',
      ],
      redaction_state: 'Secrets excluded; values are already authorized for this tenant session.',
      coverage_limitations: coverageLimitations,
      metrics: {
        'Relative scope': timeScope.value,
        'Active tests': formatInteger(enabledTests.length, locale),
        'Latest success rate': formatRatioPercent(successRate, locale, {
          maximumFractionDigits: 1,
        }),
        [t('planes.bgp.table.caption')]: formatInteger(routingEdges.length, locale),
        'Flow volume': flowBytes(flowTotal, locale),
        'Online collectors': `${formatInteger(onlineAgents.length, locale)}/${formatInteger(agents.length, locale)}`,
        'Open incidents': formatInteger(openIncidents.length, locale),
        'Burning SLOs': formatInteger(burningSLOs.length, locale),
        'Threat signals': formatInteger(threatItems.length, locale),
      },
    }),
    [
      agents.length,
      burningSLOs.length,
      coverageLimitations,
      enabledTests.length,
      flowTotal,
      locale,
      onlineAgents.length,
      openIncidents.length,
      routingEdges.length,
      scopeFrom,
      scopeTo,
      successRate,
      t,
      threatItems.length,
      timeScope.value,
    ],
  )

  function selectTimeScope(value: DashboardTimeScope) {
    setSearchParams(canonicalDashboardSearchParams(searchParams, value))
  }

  const anyLoading =
    tests.isLoading ||
    agentsQuery.isLoading ||
    incidents.isLoading ||
    alerts.isLoading ||
    results.isLoading ||
    resultsHistory.isLoading ||
    flowTop.isLoading ||
    flowCapacity.isLoading ||
    flowAnomalies.isLoading ||
    topology.isLoading ||
    cost.isLoading ||
    slos.isLoading ||
    compliance.isLoading ||
    detections.isLoading
  const anyError =
    tests.isError ||
    agentsQuery.isError ||
    incidents.isError ||
    alerts.isError ||
    results.isError ||
    resultsHistoryFailed ||
    flowTop.isError ||
    flowCapacity.isError ||
    flowAnomalies.isError ||
    topology.isError ||
    cost.isError ||
    slos.isError ||
    compliance.isError ||
    detections.isError

  return (
    <Page
      title="Dashboards"
      subtitle="Curated operating view across active tests, routing, flow, device, eBPF, cost, threat, and tenant health."
      actions={<SummaryButton />}
    >
      <NowCard />
      <section className={styles.scopeBar} aria-label="Dashboard scope and preset">
        <div className={styles.presetGroup} aria-label="Dashboard preset">
          <span className={styles.scopeLabel}>{t('dashboard.scope.preset')}</span>
          <Button
            size="sm"
            variant={preset === 'operator' ? 'primary' : 'secondary'}
            aria-pressed={preset === 'operator'}
            onClick={() => setPreset('operator')}
          >
            {t('dashboard.scope.preset.operator')}
          </Button>
          <Button
            size="sm"
            variant={preset === 'executive' ? 'primary' : 'secondary'}
            aria-pressed={preset === 'executive'}
            onClick={() => setPreset('executive')}
          >
            {t('dashboard.scope.preset.executive')}
          </Button>
          <span className={styles.presetEffect} role="status">
            {preset === 'operator'
              ? t('dashboard.scope.preset.operator.effect')
              : t('dashboard.scope.preset.executive.effect')}
          </span>
        </div>
        <Select
          className={styles.timeScopeSelect}
          label={t('dashboard.scope.time.label')}
          value={timeScope.value}
          onChange={(event) => selectTimeScope(event.target.value as DashboardTimeScope)}
          options={DASHBOARD_TIME_SCOPES.map((definition) => ({
            value: definition.value,
            label: t(definition.labelKey),
          }))}
        />
        <div className={styles.scopeContext} data-dashboard-scope-context>
          <div className={styles.scopeFact}>
            <div className={styles.scopeFactHeading}>
              <span className={styles.scopeLabel}>Tenant</span>
              <strong>{tenant.name}</strong>
            </div>
            <code data-dashboard-tenant-id>{tenant.id}</code>
          </div>
          <div className={styles.scopeFact}>
            <div className={styles.scopeFactHeading}>
              <span className={styles.scopeLabel}>{t('dashboard.scope.absolute')}</span>
              <Badge tone="info">
                {t('dashboard.scope.coordinated', { scope: timeScopeLabel })}
              </Badge>
            </div>
            <strong className={styles.scopeTimeValue} data-dashboard-time-range>
              <DateTime value={scopeFrom.toISOString()} /> –{' '}
              <DateTime value={scopeTo.toISOString()} />
            </strong>
          </div>
        </div>
        <details className={styles.scopeDetails}>
          <summary>Coverage, provenance, and redaction details</summary>
          <dl>
            <div>
              <dt>Provenance</dt>
              <dd>{reportDefinition.provenance.join(' · ')}</dd>
            </div>
            <div>
              <dt>Redaction</dt>
              <dd>{reportDefinition.redaction_state}</dd>
            </div>
            <div>
              <dt>Coverage gaps</dt>
              <dd>{coverageLimitations.join(' · ')}</dd>
            </div>
          </dl>
        </details>
      </section>

      <CustomDashboardsCard />

      {anyError ? (
        <ErrorState headingLevel={2} title="Dashboard panels unavailable" />
      ) : anyLoading ? (
        <LoadingState label="Loading dashboards..." />
      ) : (
        <>
          <div className={styles.metrics}>
            <DashboardMetric
              label="Active tests"
              value={enabledTests.length}
              detail={`${formatInteger(testItems.length, locale)} tests, ${formatRatioPercent(
                successRate,
                locale,
                { maximumFractionDigits: 1 },
              )} latest success`}
              tone={enabledTests.length > 0 ? 'success' : 'warning'}
              locale={locale}
            />
            <DashboardMetric
              label="BGP routes"
              value={routingEdges.length}
              detail={`${formatInteger(asNodes.length, locale)} AS nodes, ${formatInteger(
                prefixNodes.length,
                locale,
              )} prefixes`}
              tone={routingEdges.length > 0 ? 'success' : 'warning'}
              locale={locale}
            />
            <DashboardMetric
              label="Flow volume"
              value={flowBytes(flowTotal, locale)}
              detail={`${formatInteger(topFlows.length, locale)} ranked contributors`}
              tone={topFlows.length > 0 ? 'success' : 'warning'}
              locale={locale}
            />
            <DashboardMetric
              label="Device nodes"
              value={deviceNodes.length}
              detail={`${formatInteger(deviceEdges.length, locale)} device topology edges`}
              tone={deviceNodes.length > 0 ? 'success' : 'warning'}
              locale={locale}
            />
            <DashboardMetric
              label="eBPF evidence"
              value={complianceCoverage?.ebpf_observed ? 'observed' : 'watch'}
              detail={`${formatInteger(flowEdges.length, locale)} L7/service edges, ${formatInteger(
                anomalies.length,
                locale,
              )} anomalies`}
              tone={complianceCoverage?.ebpf_observed ? 'success' : 'warning'}
              locale={locale}
            />
            <DashboardMetric
              label="Cost"
              value={costSummary ? costText(wholeCost(costSummary), locale) : 'no price'}
              detail={
                costSummary
                  ? `${flowBytes(costSummary.total_bytes, locale)} attributed`
                  : 'waiting for cost summary'
              }
              tone={costSummary?.priced ? 'success' : 'warning'}
              locale={locale}
            />
            <DashboardMetric
              label="Threat signals"
              value={threatItems.length}
              detail={
                detections.data?.detections_running
                  ? `${formatInteger(criticalThreats, locale)} critical`
                  : 'detection engine not running'
              }
              tone={
                criticalThreats > 0
                  ? 'danger'
                  : detections.data?.detections_running && threatItems.length === 0
                    ? 'success'
                    : 'warning'
              }
              locale={locale}
            />
            <DashboardMetric
              label="Tenant health"
              value={`${formatInteger(
                tenantHealthRows.filter((r) => r.tone === 'success').length,
                locale,
              )}/${formatInteger(tenantHealthRows.length, locale)}`}
              detail={`${formatInteger(onlineAgents.length, locale)} of ${formatInteger(
                agents.length,
                locale,
              )} collectors online`}
              tone={
                onlineAgents.length === agents.length && agents.length > 0 ? 'success' : 'warning'
              }
              locale={locale}
            />
          </div>

          <div className={styles.grid} data-dashboard-preset={preset}>
            <Card className={styles.chartsCard}>
              <CardHeader
                title="Cost and capacity"
                description={`${formatInteger(serviceNodes, locale)} services · flow capacity and synthetic history use the selected ${timeScopeLabel} scope; network cost is the latest server-defined summary`}
                actions={<Badge tone="info">{timeScopeLabel}</Badge>}
              />
              <CardBody className={styles.chartStack}>
                <DashboardTrend
                  title="Network cost"
                  legend={
                    costSummary
                      ? `${flowBytes(costSummary.total_bytes, locale)} total egress, ${costText(
                          wholeCost(costSummary),
                          locale,
                        )}`
                      : 'No cost summary'
                  }
                  data={costTrend}
                  points={costSummary?.trend.map((point) => ({
                    ts: point.hour,
                    value: point.usd,
                  }))}
                  formatValue={(value) => usd(value, locale)}
                  label="Cost trend"
                  producer="Cost attribution engine"
                  producerRunning={cost.data?.cost_running}
                  producerReadiness={
                    cost.data?.cost_running
                      ? 'Ready; no trend samples were returned'
                      : 'Server reports cost_running=false'
                  }
                  lastSuccessfulIngest={costSummary?.trend.at(-1)?.hour ?? null}
                  coverageLimitation="A cost trend requires attributed flow records and current local pricing data."
                  action={
                    <Button variant="secondary" onClick={() => void navigate('/cost')}>
                      Open cost readiness
                    </Button>
                  }
                />
                <DashboardTrend
                  title="Flow capacity"
                  legend={
                    capacity.measured > capacity.series.length
                      ? `The busiest ${formatInteger(capacity.series.length, locale)} of ${formatInteger(capacity.measured, locale)} interfaces`
                      : 'One line for each interface of a router'
                  }
                  data={capacityTrend}
                  points={capacityPoints.map((point) => ({ ts: point.ts, value: point.bps }))}
                  lines={capacity}
                  formatValue={(value) => formatScaledBitRate(value, locale)}
                  label="Flow capacity trend"
                  producer="Flow collector"
                  producerReadiness="The tenant query succeeded; no capacity samples were returned"
                  lastSuccessfulIngest={latestCapacity?.ts ?? null}
                  coverageLimitation="Only registered exporters and interfaces can contribute capacity samples."
                  action={
                    <Button variant="secondary" onClick={() => void navigate('/planes/flow')}>
                      Open flow readiness
                    </Button>
                  }
                />
                <DashboardTrend
                  title="Test latency"
                  legend={
                    latency.measured > latency.series.length
                      ? `The slowest ${formatInteger(latency.series.length, locale)} of ${formatInteger(latency.measured, locale)} tests`
                      : 'One line for each test'
                  }
                  data={latencyTrend}
                  points={latencySamples.map((result) => ({
                    ts: result.observed_at,
                    value: latencyOf(result) ?? null,
                  }))}
                  lines={latency}
                  formatValue={(value) =>
                    `${formatDecimal(value, locale, { maximumFractionDigits: value < 10 ? 1 : 0 })} ms`
                  }
                  label="Synthetic latency trend"
                  producer="Synthetic result collector"
                  producerRunning={results.data?.collector_running}
                  producerReadiness={
                    results.data?.collector_running
                      ? 'Ready; no latest results were returned'
                      : 'Server reports collector_running=false'
                  }
                  lastSuccessfulIngest={latestResults.at(-1)?.observed_at ?? null}
                  coverageLimitation="Latency exists only for configured tests that have returned a result."
                  action={
                    <Button variant="secondary" onClick={() => void navigate('/targets')}>
                      Open synthetic readiness
                    </Button>
                  }
                />
                <CostBudgetTable rows={costSummary?.budgets ?? []} locale={locale} />
              </CardBody>
            </Card>

            <Card hidden={preset === 'executive'} data-dashboard-detail="operator">
              <CardHeader
                title="Active tests"
                description="Synthetic coverage and newest result by target."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <ActiveTestTable rows={activeTestRows} agentNames={agentNames} />
              </CardBody>
            </Card>

            <Card hidden={preset === 'executive'} data-dashboard-detail="operator">
              <CardHeader
                title={t('planes.stat.bgp.title')}
                description="AS, prefix, and routing-edge coverage."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <PlaneTable
                  caption={t('dashboard.bgp.table.caption')}
                  rows={bgpRows}
                  emptyTitle={t('planes.bgp.empty.title')}
                />
              </CardBody>
            </Card>

            <Card hidden={preset === 'executive'} data-dashboard-detail="operator">
              <CardHeader
                title="Flow contributors"
                description={`Ranked within the selected ${timeScopeLabel} interval.`}
                actions={<Badge tone="info">{timeScopeLabel}</Badge>}
              />
              <CardBody>
                <FlowTable rows={topFlows.slice(0, 5)} locale={locale} />
              </CardBody>
            </Card>

            <Card hidden={preset === 'executive'} data-dashboard-detail="operator">
              <CardHeader
                title="Device inventory"
                description="Device topology and collector evidence."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <PlaneTable
                  caption="Device inventory dashboard"
                  rows={deviceRows}
                  emptyTitle="No device inventory evidence"
                />
              </CardBody>
            </Card>

            <Card hidden={preset === 'executive'} data-dashboard-detail="operator">
              <CardHeader
                title="eBPF / L7"
                description={`Latest service map with flow anomalies from the selected ${timeScopeLabel} interval.`}
                actions={<Badge tone="info">{timeScopeLabel}</Badge>}
              />
              <CardBody>
                <PlaneTable
                  caption="eBPF evidence dashboard"
                  rows={ebpfRows}
                  emptyTitle="No eBPF evidence"
                />
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                title="Threat signals"
                description="Confidence-scored detections, never inline blocking."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <ThreatTable rows={threatItems.slice(0, 5)} locale={locale} />
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                title="Tenant health"
                description={`Session-scoped to tenant ${tenant.id}`}
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <PlaneTable
                  caption="Tenant health dashboard"
                  rows={tenantHealthRows}
                  emptyTitle="No tenant health signals"
                />
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                title="Incident watch"
                description="Current open incidents; not a historical interval query."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <IncidentTable incidents={openIncidents.slice(0, 5)} locale={locale} />
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                title="SLO burn"
                description="Current server-evaluated burn state and configured SLO windows."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <SLOTable rows={burningSLOs.slice(0, 5)} locale={locale} />
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                title="Alert signals"
                description="Current active alerts; not a historical interval query."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <AlertTable rows={activeAlerts.slice(0, 5)} />
              </CardBody>
            </Card>

            <Card>
              <CardHeader
                title="Policy posture"
                description="Latest compliance verdicts from the tenant read model."
                actions={<Badge tone="neutral">{t('dashboard.scope.latest')}</Badge>}
              />
              <CardBody>
                <ComplianceTable rows={violations.slice(0, 5)} />
              </CardBody>
            </Card>
          </div>
        </>
      )}
      <DashboardReportingCard
        preset={preset}
        definition={reportDefinition}
        snapshotAvailable={!anyError && !anyLoading}
      />
    </Page>
  )
}

/** Tall enough for an axis with more than one number on it. */
const PLOT_HEIGHT = 'calc(var(--space-8) * 4)'

function DashboardTrend({
  title,
  legend,
  data,
  points,
  lines,
  formatValue,
  label,
  producer,
  producerRunning,
  producerReadiness,
  lastSuccessfulIngest,
  coverageLimitation,
  action,
}: {
  title: string
  legend: ReactElement | string
  data: number[]
  /** Several lines over the same samples, when they are not all of one thing. */
  lines?: Lines
  /** Timestamped samples upgrade the trend from Sparkline to the real
   * time-axis TimeSeries (S11/S43 first slice); plain values keep Sparkline. */
  points?: { ts: string; value: number | null }[]
  formatValue?: (value: number) => string
  label: string
  producer: string
  producerRunning?: boolean
  producerReadiness: string
  lastSuccessfulIngest: string | null
  coverageLimitation: string
  action: ReactElement
}) {
  if (points && points.length >= 2) {
    return (
      <ChartShell title={title} legend={legend} height="auto">
        <TimeSeries
          label={label}
          timestamps={lines?.timestamps ?? points.map((point) => point.ts)}
          series={lines?.series ?? [{ label: title, values: points.map((point) => point.value) }]}
          plotHeight={PLOT_HEIGHT}
          formatValue={formatValue}
        />
      </ChartShell>
    )
  }
  // Decision 2026-07-24: one sample reads as a VALUE, not a chart — a big
  // stat tile in the same frame, honest about its sample count.
  if (points && points.length === 1) {
    const point = points[0]
    const value =
      point.value == null ? '—' : formatValue ? formatValue(point.value) : String(point.value)
    return (
      <ChartShell title={title} legend={legend}>
        <div
          className={styles.singleSample}
          role="img"
          aria-label={`${label}: ${value}, single sample`}
        >
          <strong>{value}</strong>
          <span>
            1 sample · <DateTime value={point.ts} />
          </span>
        </div>
      </ChartShell>
    )
  }
  if (data.length > 0) {
    return (
      <ChartShell title={title} legend={legend}>
        <Sparkline data={data} label={label} />
      </ChartShell>
    )
  }

  return (
    <HonestDataState
      state={classifySurfaceTruth({ producerRunning })}
      producer={producer}
      producerReadiness={producerReadiness}
      lastSuccessfulIngest={lastSuccessfulIngest}
      coverageLimitation={coverageLimitation}
      action={action}
    />
  )
}

function DashboardMetric({
  label,
  value,
  detail,
  tone,
  locale,
}: {
  label: string
  value: number | string
  detail: string
  tone: 'success' | 'warning' | 'danger'
  locale: string
}) {
  return (
    <Card>
      <CardBody className={styles.metric}>
        <span className={styles.metricLabel}>{label}</span>
        <span className={styles.metricValue}>
          {typeof value === 'number' ? compact(value, locale) : value}
        </span>
        <span className={styles.metricDetail}>{detail}</span>
        {/* Signal on exception: eight identical green pills flatten the scan.
            Steady reads as quiet text; only non-steady states earn a badge. */}
        {tone === 'success' ? (
          <span className={styles.metricSteady}>steady</span>
        ) : (
          // Decision 2026-07-24: the badge says how bad — warning watches,
          // danger is failing.
          <Badge tone={tone}>{tone === 'danger' ? 'failing' : 'watch'}</Badge>
        )}
      </CardBody>
    </Card>
  )
}

function ActiveTestTable({
  rows,
  agentNames,
}: {
  rows: Test[]
  agentNames: ReadonlyMap<string, string>
}) {
  const columns: Column<Test>[] = [
    {
      key: 'test',
      header: 'Test',
      wrap: true,
      render: (test) => (
        <span>
          <strong>{test.name}</strong>
          <span className={styles.inlineDetail}>
            {' '}
            {test.type === 'agent'
              ? agentTestSummary(test, agentNames)
              : `${typeName(test.type)}, ${test.target}`}
          </span>
        </span>
      ),
    },
    { key: 'latest', header: 'Latest', render: (test) => <TestStatus test={test} /> },
    { key: 'duration', header: 'Latency', render: (test) => <TestLatency test={test} /> },
  ]
  return (
    <Table
      caption="Active tests dashboard"
      columns={columns}
      rows={rows}
      rowKey={(test) => test.id}
      empty={
        <EmptyState
          title="No active tests"
          description="Create a synthetic test first."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function PlaneTable({
  caption,
  rows,
  emptyTitle,
}: {
  caption: string
  rows: PlaneRow[]
  emptyTitle: string
}) {
  const columns: Column<PlaneRow>[] = [
    { key: 'status', header: 'Status', render: (r) => <Badge tone={r.tone}>{r.status}</Badge> },
    { key: 'name', header: 'Name', wrap: true, render: (r) => <strong>{r.name}</strong> },
    { key: 'detail', header: 'Detail', wrap: true, render: (r) => r.detail },
    { key: 'value', header: 'Value', wrap: true, render: (r) => r.value },
  ]
  return (
    <Table
      caption={caption}
      columns={columns}
      rows={rows}
      rowKey={(r) => r.id}
      empty={
        <EmptyState
          title={emptyTitle}
          description="This tenant has no served data yet."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function CostBudgetTable({ rows, locale }: { rows: BudgetStatus[]; locale: string }) {
  const columns: Column<BudgetStatus>[] = [
    { key: 'scope', header: 'Scope', render: (b) => `${b.kind}: ${b.name}` },
    { key: 'spent', header: 'Spent', numeric: true, render: (b) => usd(b.spent_usd, locale) },
    { key: 'budget', header: 'Budget', numeric: true, render: (b) => usd(b.monthly_usd, locale) },
    {
      key: 'state',
      header: 'State',
      render: (b) => (
        <Badge tone={b.exceeded ? 'danger' : 'success'}>{b.exceeded ? 'over' : 'ok'}</Badge>
      ),
    },
  ]
  return (
    <Table
      caption="Cost budget dashboard"
      columns={columns}
      rows={rows}
      rowKey={(b) => `${b.kind}-${b.name}`}
      empty={
        <EmptyState
          title="No cost budgets"
          description="Budget definitions are not configured."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function ThreatTable({ rows, locale }: { rows: Detection[]; locale: string }) {
  const columns: Column<Detection>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (d) => <Badge tone={severityTone(d.severity)}>{d.severity}</Badge>,
    },
    { key: 'title', header: 'Detection', render: (d) => <strong>{d.title}</strong> },
    {
      key: 'confidence',
      header: 'Confidence',
      numeric: true,
      render: (d) => formatThreatConfidence(d.confidence, locale),
    },
    { key: 'source', header: 'Source', render: (d) => d.source || d.plane },
  ]
  return (
    <Table
      caption="Threat signal dashboard"
      columns={columns}
      rows={rows}
      rowKey={(d) => d.id}
      empty={
        <EmptyState
          title="No threat detections"
          description="Detection engine is quiet."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function bgpDashboardRows(
  edges: TopoEdge[],
  asNodes: TopoNode[],
  prefixNodes: TopoNode[],
): PlaneRow[] {
  const labels = new Map([...asNodes, ...prefixNodes].map((node) => [node.id, node.label]))
  const rows: PlaneRow[] = edges.slice(0, 5).map((edge, i) => ({
    id: `bgp-edge-${i}-${edge.from}-${edge.to}`,
    name:
      edge.label || `${labels.get(edge.from) ?? edge.from} -> ${labels.get(edge.to) ?? edge.to}`,
    status: 'observed',
    tone: 'success',
    detail: `${labels.get(edge.from) ?? edge.from} to ${labels.get(edge.to) ?? edge.to}`,
    value: 'routing edge',
  }))
  if (rows.length > 0) return rows
  if (asNodes.length === 0 && prefixNodes.length === 0) return []
  return [
    {
      id: 'bgp-node-coverage',
      name: 'BGP node coverage',
      status: 'partial',
      tone: 'warning',
      detail: `${asNodes.length} AS nodes, ${prefixNodes.length} prefixes`,
      value: 'waiting for routing edges',
    },
  ]
}

function deviceDashboardRows(
  deviceNodes: TopoNode[],
  deviceEdges: TopoEdge[],
  agents: Agent[],
  locale: string,
): PlaneRow[] {
  const collectors = agentsWithCapability(agents, 'device')
  return deviceNodes.slice(0, 5).map((node) => {
    const edgeCount = deviceEdges.filter(
      (edge) => edge.from === node.id || edge.to === node.id,
    ).length
    return {
      id: node.id,
      name: node.label,
      status: 'observed',
      tone: 'success',
      detail: `${formatInteger(edgeCount, locale)} topology edges`,
      value:
        collectors.length > 0
          ? `${formatInteger(collectors.length, locale)} device collectors`
          : 'topology evidence',
    }
  })
}

function ebpfDashboardRows(
  flowEdges: TopoEdge[],
  anomalies: FlowAnomaly[],
  coverage: ComplianceCoverage | undefined,
  agents: Agent[],
  locale: string,
): PlaneRow[] {
  const collectors = agentsWithCapability(agents, 'ebpf')
  const rows: PlaneRow[] = flowEdges.slice(0, 5).map((edge, i) => ({
    id: `ebpf-edge-${i}-${edge.from}-${edge.to}`,
    name: edge.label || `${edge.from} -> ${edge.to}`,
    status: coverage?.ebpf_observed ? 'observed' : 'flow-only',
    tone: coverage?.ebpf_observed ? 'success' : 'warning',
    detail: `${edge.from} to ${edge.to}`,
    value:
      collectors.length > 0
        ? `${formatInteger(collectors.length, locale)} eBPF collectors`
        : `${formatInteger(anomalies.length, locale)} anomaly signals`,
  }))
  if (rows.length > 0) return rows
  return anomalies.slice(0, 5).map((a) => ({
    id: `ebpf-anomaly-${a.exporter}-${a.iface}-${a.ts}`,
    name: `${a.exporter || 'exporter'} if${a.iface}`,
    status: 'anomaly',
    tone: 'warning',
    detail: a.model || 'local model',
    value: `${formatDecimal(a.sigma, locale, { maximumFractionDigits: 1 })} sigma`,
  }))
}

function tenantHealthDashboardRows({
  tenantID,
  userEmail,
  agents,
  topologyRunning,
  costRunning,
  complianceRunning,
  detectionsRunning,
  locale,
}: {
  tenantID: string
  userEmail: string
  agents: Agent[]
  topologyRunning: boolean
  costRunning: boolean
  complianceRunning: boolean
  detectionsRunning: boolean
  locale: string
}): PlaneRow[] {
  const online = agents.filter((a) => a.status === 'online').length
  return [
    {
      id: 'tenant-scope',
      name: 'Tenant scope',
      status: 'scoped',
      tone: 'success',
      detail: tenantID,
      value: userEmail,
    },
    {
      id: 'collector-fleet',
      name: 'Collector fleet',
      status: online === agents.length && agents.length > 0 ? 'steady' : 'watch',
      tone: online === agents.length && agents.length > 0 ? 'success' : 'warning',
      detail: `${formatInteger(online, locale)} of ${formatInteger(agents.length, locale)} online`,
      value: capabilitySummary(agents),
    },
    {
      id: 'engines',
      name: 'Engines',
      status:
        topologyRunning && costRunning && complianceRunning && detectionsRunning
          ? 'running'
          : 'watch',
      tone:
        topologyRunning && costRunning && complianceRunning && detectionsRunning
          ? 'success'
          : 'warning',
      detail: 'topology, cost, compliance, threat',
      value: `${formatInteger(
        [topologyRunning, costRunning, complianceRunning, detectionsRunning].filter(Boolean).length,
        locale,
      )}/4 running`,
    },
  ]
}

function agentsWithCapability(agents: Agent[], capability: string): Agent[] {
  return agents.filter((agent) => agent.capabilities.includes(capability))
}

function capabilitySummary(agents: Agent[]): string {
  const caps = new Set(agents.flatMap((a) => a.capabilities))
  return caps.size > 0 ? [...caps].sort().join(', ') : 'no capabilities'
}

function IncidentTable({ incidents, locale }: { incidents: Incident[]; locale: string }) {
  const columns: Column<Incident>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (i) => <Badge tone={severityTone(i.severity)}>{i.severity}</Badge>,
    },
    {
      key: 'title',
      header: 'Incident',
      wrap: true,
      render: (i) => (
        <span>
          <strong>{i.title || i.target || i.id}</strong>{' '}
          <span className={styles.inlineDetail}>
            <DateTime value={i.last_seen_at} />
          </span>
        </span>
      ),
    },
    {
      key: 'signals',
      header: 'Signals',
      numeric: true,
      render: (i) => formatInteger(i.signal_count, locale),
    },
  ]
  return (
    <Table
      caption="Open incident dashboard"
      columns={columns}
      rows={incidents}
      rowKey={(i) => i.id}
      empty={
        <EmptyState
          title="No open incidents"
          description="Correlated incidents are quiet."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function FlowTable({ rows, locale }: { rows: FlowTopRow[]; locale: string }) {
  const columns: Column<FlowTopRow>[] = [
    {
      key: 'key',
      header: 'Contributor',
      wrap: true,
      render: (r) => (
        <span>
          <strong>{r.key}</strong>
          {r.detail ? <span className={styles.inlineDetail}> → {r.detail}</span> : null}
        </span>
      ),
    },
    {
      key: 'bytes',
      header: 'Bytes',
      numeric: true,
      render: (r) => formatScaledBytes(r.bytes, locale),
    },
    { key: 'flows', header: 'Flows', numeric: true, render: (r) => compact(r.flows, locale) },
  ]
  return (
    <Table
      caption="Top flow contributors dashboard"
      columns={columns}
      rows={rows}
      rowKey={(r) => `${r.key}-${r.detail ?? ''}`}
      empty={
        <EmptyState
          title="No flow contributors"
          description="Flow collectors are quiet."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function SLOTable({ rows, locale }: { rows: SLOStatus[]; locale: string }) {
  const columns: Column<SLOStatus>[] = [
    { key: 'name', header: 'SLO', render: (s) => <strong>{s.display_name || s.name}</strong> },
    {
      key: 'budget',
      header: 'Budget',
      render: (s) => `${pct(s.error_budget_remaining, locale)} left`,
    },
    {
      key: 'burn',
      header: 'Burn',
      render: (s) => {
        const firing = s.burn_rates.find((b) => b.firing || b.burn > b.limit)
        return firing ? (
          <Badge tone="danger">{`${firing.window} ${formatMultiplier(firing.burn, locale)}`}</Badge>
        ) : (
          'steady'
        )
      },
    },
  ]
  return (
    <Table
      caption="SLO burn dashboard"
      columns={columns}
      rows={rows}
      rowKey={(s) => s.name}
      empty={
        <EmptyState
          title="No SLO burn"
          description="No SLO is above its burn threshold."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function AlertTable({ rows }: { rows: ActiveAlert[] }) {
  const columns: Column<ActiveAlert>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (a) => <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>,
    },
    { key: 'rule', header: 'Rule', render: (a) => <strong>{a.rule_name}</strong> },
    { key: 'reason', header: 'Reason', render: (a) => a.reason },
  ]
  return (
    <Table
      caption="Active alert dashboard"
      columns={columns}
      rows={rows}
      rowKey={(a) => a.fingerprint}
      empty={
        <EmptyState
          title="No active alerts"
          description="Alert evaluator is quiet."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}

function ComplianceTable({ rows }: { rows: RuleResult[] }) {
  const columns: Column<RuleResult>[] = [
    { key: 'rule', header: 'Rule', render: (r) => <strong>{r.rule_id}</strong> },
    { key: 'path', header: 'Path', render: (r) => `${r.from} to ${r.to}` },
    { key: 'violations', header: 'Violations', numeric: true, render: (r) => r.violations },
  ]
  return (
    <Table
      caption="Segmentation violation dashboard"
      columns={columns}
      rows={rows}
      rowKey={(r) => `${r.policy}-${r.rule_id}`}
      empty={
        <EmptyState
          title="No segmentation violations"
          description="Observed policies are clean."
          preview={<DashboardPreview />}
        />
      }
    />
  )
}
