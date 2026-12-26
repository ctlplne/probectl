// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo } from 'react'
import { useQueries, useQuery } from '@tanstack/react-query'
import styles from './customDashboards.module.css'
import {
  Badge,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  LoadingState,
  Table,
  type BadgeTone,
} from '../../components'
import { TimeSeries } from '../../components/TimeSeries'
import { DateTime } from '../../time/DateTime'
import { useI18n } from '../../i18n/useI18n'
import { useTime } from '../../time/useTime'
import { formatDecimal, formatInteger, formatScaledBitRate } from '../../i18n/number'
import { isApiStatus } from '../../api/client'
import { useActiveAlerts, type ActiveAlert } from '../../api/alerts'
import { useIncidents } from '../../api/incidents'
import { flattenAgents, useAgentNames, useAllAgents } from '../../api/agents'
import { useFlowTop, type FlowTopRow } from '../../api/planes'
import type { Test } from '../../api/tests'
import { NowPanel } from '../../now/Now'
import { useAllTests } from './useAllTests'
import { roundTripOf } from '../testForm'
import {
  alignSeries,
  flowRateQuery,
  testMetricSeriesQuery,
  WINDOW_MS,
  type CustomDashboardPanel,
  type CustomDashboardWindow,
  type CustomStatMetric,
  type CustomTestMetric,
  type TestMeasure,
  type CustomTrafficBy,
} from '../../api/customDashboards'

function bytesLabel(n: number, locale: string): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = n
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit++
  }
  return `${unit === 0 ? formatInteger(value, locale) : formatDecimal(value, locale)} ${units[unit]}`
}

/** How often a panel that says how it is now asks again. */
const LIVE = 30_000

export function CustomPanel({
  panel,
  window,
  testsByID,
}: {
  panel: CustomDashboardPanel
  window: CustomDashboardWindow
  testsByID: Map<string, Test>
}) {
  const body = (() => {
    switch (panel.kind) {
      case 'verdict':
        return <NowPanel />
      case 'test_state':
        return <TestStatePanel testIDs={panel.test_ids ?? []} />
      case 'test_metric':
        return (
          <TestMetricPanel
            panel={panel}
            metric={panel.metric as CustomTestMetric}
            window={window}
            testsByID={testsByID}
          />
        )
      case 'test_grid':
        return (
          <TestGridPanel
            testIDs={panel.test_ids ?? []}
            title={panel.title}
            metric={panel.metric as CustomTestMetric}
            window={window}
            testsByID={testsByID}
          />
        )
      case 'stat':
        return <StatPanel metric={panel.metric as CustomStatMetric} />
      case 'alerts':
        return <AlertsPanel testIDs={panel.test_ids ?? []} />
      case 'flow_top':
        return <FlowTopPanel by={(panel.metric as CustomTrafficBy) ?? 'pair'} window={window} />
      case 'flow_chart':
        return (
          <FlowChartPanel
            title={panel.title}
            by={panel.metric as CustomTrafficBy}
            window={window}
          />
        )
    }
  })()
  return (
    <Card className={panel.width === 'full' ? styles.full : undefined} data-custom-panel={panel.id}>
      <CardHeader title={panel.title} />
      <CardBody>{body}</CardBody>
    </Card>
  )
}

type Answer = { isError: boolean; data: unknown; dataUpdatedAt: number }

/** Nothing was ever read. What was read before stays, with a word on how old it is. */
const nothingRead = (answers: readonly Answer[]) =>
  answers.some((one) => one.isError && one.data === undefined)

function Old({ answers }: { answers: readonly Answer[] }) {
  const { t } = useI18n()
  const { format } = useTime()
  const since = answers.filter((one) => one.isError).map((one) => one.dataUpdatedAt)
  if (since.length === 0) return null
  return (
    <p className={styles.error} role="status">
      {t('customDashboards.panel.old', { time: format(Math.min(...since)).text })}
    </p>
  )
}

/** The latency of a test that sends packets is its round trip: its run also waits between them. */
const measureOf = (metric: CustomTestMetric, test: Test | undefined): TestMeasure =>
  (metric === 'latency' && test && roundTripOf(test)) || metric

const PLOT_HEIGHT = 'calc(var(--space-8) * 6)'

/** Nothing works more often than always, so the axis ends at 100%. */
const SHARE: [number, number] = [0, 100]

function TestMetricPanel({
  panel,
  metric,
  window,
  testsByID,
}: {
  panel: CustomDashboardPanel
  metric: CustomTestMetric
  window: CustomDashboardWindow
  testsByID: Map<string, Test>
}) {
  const { t, locale } = useI18n()
  const testIDs = panel.test_ids ?? []
  // api-error-covered: names — part of the ID stays
  const names = useAgentNames()
  const results = useQueries({
    queries: testIDs.map((testID) =>
      testMetricSeriesQuery(testID, measureOf(metric, testsByID.get(testID)), window),
    ),
  })
  const loading = results.some((r) => r.isLoading)
  const unavailable = results.some((r) => isApiStatus(r.error, 503))
  const failed = nothingRead(results)
  const series = useMemo(
    () => results.flatMap((r) => r.data ?? []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [results.map((r) => r.dataUpdatedAt).join(',')],
  )
  const testName = (id: string) =>
    testsByID.get(id)?.name ?? t('customDashboards.panel.deletedTest')
  if (loading) return <LoadingState />
  if (unavailable) return <p className={styles.note}>{t('customDashboards.panel.unavailable')}</p>
  if (failed) return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  if (series.every((s) => s.points.length === 0)) {
    return <p className={styles.note}>{t('customDashboards.panel.noData')}</p>
  }
  const quiet = testIDs.filter((id) => !series.some((s) => s.testID === id && s.points.length > 0))
  const aligned = alignSeries(series, window)
  const agentCounts = new Map<string, number>()
  for (const s of series) agentCounts.set(s.testID, (agentCounts.get(s.testID) ?? 0) + 1)
  const metricLabel = t(`customDashboards.metric.${metric}`)
  return (
    <>
      <Old answers={results} />
      <TimeSeries
        label={t('customDashboards.panel.chart', {
          title: panel.title,
          metric: metricLabel,
          tests: testIDs.map(testName).join(', '),
        })}
        timestamps={aligned.timestamps}
        plotHeight={PLOT_HEIGHT}
        yRange={metric === 'availability' ? SHARE : undefined}
        series={series.map((s, i) => ({
          label:
            (agentCounts.get(s.testID) ?? 0) > 1 && s.agentID
              ? `${testName(s.testID)} · ${names.get(s.agentID) ?? s.agentID.slice(0, 8)}`
              : testName(s.testID),
          values: aligned.values[i],
          colorIndex: i,
        }))}
        formatValue={(v) => formatDecimal(v, locale, { maximumFractionDigits: 1 })}
      />
      {quiet.length > 0 ? (
        <p className={styles.note}>
          {t('customDashboards.panel.noDataFor', { tests: quiet.map(testName).join(', ') })}
        </p>
      ) : null}
    </>
  )
}

type State = 'failing' | 'degraded' | 'no_data' | 'passing' | 'disabled'
const WORST_FIRST: readonly State[] = ['failing', 'degraded', 'no_data', 'passing', 'disabled']
const stateOf = (test: Test): State =>
  test.enabled === false ? 'disabled' : (test.health?.state ?? 'no_data')
/** More tiles than this nobody can read. */
const MOST_TILES = 40

/** How tests are doing at this moment, a tile for each. If none are chosen, it is all that are switched on,
 * with those first that need somebody. */
function TestStatePanel({ testIDs }: { testIDs: string[] }) {
  const { t } = useI18n()
  const tests = useAllTests(true, LIVE)
  if (tests.isLoading) return <LoadingState />
  if (nothingRead([tests]))
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const all = tests.data ?? []
  const chosen = testIDs.length
    ? testIDs.flatMap((id) => all.find((test) => test.id === id) ?? [])
    : all
        .filter((test) => test.enabled)
        .sort((a, b) => WORST_FIRST.indexOf(stateOf(a)) - WORST_FIRST.indexOf(stateOf(b)))
  if (chosen.length === 0)
    return <p className={styles.note}>{t('customDashboards.panel.noData')}</p>
  return (
    <>
      <Old answers={[tests]} />
      <ul className={styles.tiles}>
        {chosen.slice(0, MOST_TILES).map((test) => {
          const state = stateOf(test)
          return (
            <li key={test.id} data-state={state}>
              <strong className={styles.tileName}>{test.name}</strong>
              <span className={styles.tileState}>{t(`customDashboards.state.${state}`)}</span>
              {state === 'failing' || state === 'degraded' ? (
                <span className={styles.tileWhy}>
                  {test.health?.problem || test.health?.last_error}
                </span>
              ) : null}
            </li>
          )
        })}
      </ul>
    </>
  )
}

/** A cell's color: against fixed limits for what works, against the fastest agent for time. */
function gridTone(metric: CustomTestMetric, value: number, fastest: number): BadgeTone {
  switch (metric) {
    case 'availability':
      return value >= 99 ? 'success' : value >= 95 ? 'warning' : 'danger'
    case 'loss':
      return value <= 1 ? 'success' : value <= 5 ? 'warning' : 'danger'
    default:
      // A few milliseconds are no problem, however many times the fastest they are.
      if (value - fastest < 10) return 'success'
      return value >= fastest * 4 ? 'danger' : value >= fastest * 2 ? 'warning' : 'success'
  }
}

/** Tests down, agents across, and a color that says where to look. */
function TestGridPanel({
  testIDs,
  title,
  metric,
  window,
  testsByID,
}: {
  testIDs: string[]
  title: string
  metric: CustomTestMetric
  window: CustomDashboardWindow
  testsByID: Map<string, Test>
}) {
  const { t, locale } = useI18n()
  // api-error-covered: names — part of the ID stays
  const names = useAgentNames()
  const results = useQueries({
    queries: testIDs.map((testID) =>
      testMetricSeriesQuery(testID, measureOf(metric, testsByID.get(testID)), window),
    ),
  })
  if (results.some((r) => r.isLoading)) return <LoadingState />
  if (results.some((r) => isApiStatus(r.error, 503)))
    return <p className={styles.note}>{t('customDashboards.panel.unavailable')}</p>
  if (nothingRead(results))
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const rows = testIDs.map((testID, i) => {
    const cells = new Map<string, number>()
    for (const { agentID, points } of results[i].data ?? [])
      if (points.length > 0)
        cells.set(agentID, points.reduce((sum, p) => sum + p.value, 0) / points.length)
    return { testID, cells, fastest: Math.min(...cells.values()) }
  })
  const agentName = (id: string) => names.get(id) ?? id.slice(0, 8)
  const agents = [...new Set(rows.flatMap((row) => [...row.cells.keys()]))].sort((a, b) =>
    agentName(a).localeCompare(agentName(b), locale),
  )
  if (agents.length === 0)
    return <p className={styles.note}>{t('customDashboards.panel.noData')}</p>
  const unit = metric === 'availability' || metric === 'loss' ? '%' : ' ms'
  return (
    <>
      <Old answers={results} />
      <Table
        caption={`${title}: ${t(`customDashboards.metric.${metric}`)}`}
        rows={rows}
        rowKey={(row) => row.testID}
        columns={[
          {
            key: 'test',
            header: t('customDashboards.col.test'),
            // An average over the window hides what is wrong at this moment, and a line that loses
            // packets is available all the same. So the name says how the test is doing now.
            render: (row) => {
              const test = testsByID.get(row.testID)
              const state = test && stateOf(test)
              return (
                <>
                  <strong>{test?.name ?? t('customDashboards.panel.deletedTest')}</strong>
                  {state === 'failing' || state === 'degraded' ? (
                    <span className={styles.nowBad} data-state={state}>
                      {t(`customDashboards.state.${state}`)}:{' '}
                      {test?.health?.problem || test?.health?.last_error}
                    </span>
                  ) : null}
                </>
              )
            },
          },
          ...agents.map((id) => ({
            key: id,
            header: agentName(id),
            render: (row: (typeof rows)[number]) => {
              const value = row.cells.get(id)
              if (value === undefined) return <span className={styles.note}>—</span>
              return (
                <Badge
                  tone={gridTone(metric, value, row.fastest)}
                  className="w-full justify-center py-1"
                >
                  {formatDecimal(value, locale, { maximumFractionDigits: 1 })}
                  {unit}
                </Badge>
              )
            },
          })),
        ]}
      />
      <p className={styles.note}>
        {t(
          metric === 'availability'
            ? 'customDashboards.grid.availability'
            : metric === 'loss'
              ? 'customDashboards.grid.loss'
              : 'customDashboards.grid.time',
        )}
      </p>
    </>
  )
}

function StatPanel({ metric }: { metric: CustomStatMetric }) {
  const { t, locale } = useI18n()
  // api-error-covered: incidents, alerts, agents, tests — the number that is missing, or how old it is, is shown
  const incidents = useIncidents(metric === 'open_incidents')
  const alerts = useActiveAlerts(metric === 'firing_alerts')
  const agents = useAllAgents(metric === 'agents_online', LIVE)
  const tests = useAllTests(metric === 'failing_tests', LIVE)
  const source = {
    open_incidents: {
      loading: incidents.isLoading,
      answer: incidents,
      value: incidents.data?.filter((i) => i.status === 'open').length,
    },
    firing_alerts: {
      loading: alerts.isLoading,
      answer: alerts,
      value: alerts.data?.items.length,
    },
    failing_tests: {
      loading: tests.isLoading,
      answer: tests,
      value: tests.data?.filter(
        (test) => test.enabled !== false && test.health?.state === 'failing',
      ).length,
    },
    agents_online: {
      loading: agents.isLoading,
      answer: agents,
      value: agents.data
        ? flattenAgents(agents.data.pages).filter((a) => a.status === 'online').length
        : undefined,
    },
  }[metric]
  if (source.loading) return <LoadingState />
  if (source.value === undefined)
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const value = source.value
  const tone = metric === 'agents_online' ? 'success' : value > 0 ? 'danger' : 'success'
  return (
    <div className={styles.stat}>
      <Old answers={[source.answer]} />
      <span className={styles.statValue} data-custom-stat={metric}>
        {formatInteger(value, locale)}
      </span>
      <Badge tone={tone}>{t(`customDashboards.stat.${metric}`)}</Badge>
    </div>
  )
}

function AlertsPanel({ testIDs }: { testIDs: string[] }) {
  const { t } = useI18n()
  const alerts = useActiveAlerts()
  if (alerts.isLoading) return <LoadingState />
  if (nothingRead([alerts]))
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const old = <Old answers={[alerts]} />
  const wanted = new Set(testIDs)
  const rows = (alerts.data?.items ?? []).filter(
    (a) => wanted.size === 0 || wanted.has(a.labels?.test_id ?? ''),
  )
  if (rows.length === 0) {
    // "No alerts" is only good news while somebody looks.
    return alerts.isError ? (
      old
    ) : (
      <EmptyState headingLevel={3} icon="check" title={t('customDashboards.panel.noAlerts')} />
    )
  }
  return (
    <>
      {old}
      <Table<ActiveAlert>
        caption={t('customDashboards.kind.alerts')}
        rows={rows}
        rowKey={(a) => a.fingerprint}
        columns={[
          { key: 'rule', header: t('customDashboards.col.rule'), render: (a) => a.rule_name },
          {
            key: 'severity',
            header: t('customDashboards.col.severity'),
            render: (a) => (
              <Badge tone={a.severity === 'critical' ? 'danger' : 'warning'}>{a.severity}</Badge>
            ),
          },
          {
            key: 'since',
            header: t('customDashboards.col.since'),
            render: (a) => <DateTime value={a.since} />,
          },
        ]}
      />
    </>
  )
}

/** What a row of traffic stands for, as one line. */
function trafficName(by: CustomTrafficBy, row: FlowTopRow): string {
  if (!row.detail) return row.key
  return by === 'pair' ? `${row.key} → ${row.detail}` : row.detail
}

function FlowChartPanel({
  title,
  by,
  window,
}: {
  title: string
  by: CustomTrafficBy
  window: CustomDashboardWindow
}) {
  const { t, locale } = useI18n()
  const traffic = useQuery(flowRateQuery(by, window))
  if (traffic.isLoading) return <LoadingState />
  if (isApiStatus(traffic.error, 503))
    return <p className={styles.note}>{t('customDashboards.panel.unavailable')}</p>
  if (nothingRead([traffic]))
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const lines = traffic.data ?? []
  if (lines.length === 0)
    return <p className={styles.note}>{t('customDashboards.panel.noFlows')}</p>
  const aligned = alignSeries(lines, window)
  return (
    <>
      <Old answers={[traffic]} />
      <TimeSeries
        label={title}
        timestamps={aligned.timestamps}
        plotHeight={PLOT_HEIGHT}
        series={lines.map((line, i) => ({
          label: line.labels.name ?? line.labels.key ?? '',
          values: aligned.values[i],
          colorIndex: i,
        }))}
        formatValue={(value) => formatScaledBitRate(value, locale)}
      />
    </>
  )
}

function FlowTopPanel({ by, window }: { by: CustomTrafficBy; window: CustomDashboardWindow }) {
  const { t, locale } = useI18n()
  // api-error-covered: flows — nothingRead and Old say so
  const flows = useFlowTop(by, window, 10, [], '3m', true, LIVE)
  if (flows.isLoading) return <LoadingState />
  if (nothingRead([flows]))
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const rows = flows.data?.items ?? []
  if (rows.length === 0) return <p className={styles.note}>{t('customDashboards.panel.noFlows')}</p>
  return (
    <>
      <Old answers={[flows]} />
      <Table<FlowTopRow>
        caption={t('customDashboards.kind.flow_top')}
        rows={rows}
        rowKey={(r) => `${r.key}/${r.detail ?? ''}`}
        columns={[
          {
            key: 'who',
            header: t(`customDashboards.by.${by}`),
            render: (r) => trafficName(by, r),
          },
          {
            key: 'rate',
            header: t('customDashboards.col.rate'),
            numeric: true,
            render: (r) => formatScaledBitRate((r.bytes * 8_000) / WINDOW_MS[window], locale),
          },
          {
            key: 'bytes',
            header: t('customDashboards.col.bytes'),
            numeric: true,
            render: (r) => bytesLabel(r.bytes, locale),
          },
        ]}
      />
    </>
  )
}
