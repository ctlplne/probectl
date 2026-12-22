// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo } from 'react'
import { useQueries } from '@tanstack/react-query'
import styles from './customDashboards.module.css'
import {
  Badge,
  Card,
  CardBody,
  CardHeader,
  EmptyState,
  LoadingState,
  Table,
} from '../../components'
import { TimeSeries } from '../../components/TimeSeries'
import { DateTime } from '../../time/DateTime'
import { useI18n } from '../../i18n/useI18n'
import { formatDecimal, formatInteger } from '../../i18n/number'
import { isApiStatus } from '../../api/client'
import { useActiveAlerts, type ActiveAlert } from '../../api/alerts'
import { useIncidents } from '../../api/incidents'
import { flattenAgents, useAgentNames, useAgents } from '../../api/agents'
import { useFlowTop, type FlowTopRow } from '../../api/planes'
import type { Test } from '../../api/tests'
import { useAllTests } from './useAllTests'
import {
  alignSeries,
  testMetricSeriesQuery,
  type CustomDashboardPanel,
  type CustomDashboardWindow,
  type CustomStatMetric,
  type CustomTestMetric,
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
      case 'test_metric':
        return (
          <TestMetricPanel
            panel={panel}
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
        return <FlowTopPanel window={window} />
    }
  })()
  return (
    <Card className={panel.width === 'full' ? styles.full : undefined} data-custom-panel={panel.id}>
      <CardHeader title={panel.title} />
      <CardBody>{body}</CardBody>
    </Card>
  )
}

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
    queries: testIDs.map((testID) => testMetricSeriesQuery(testID, metric, window)),
  })
  const loading = results.some((r) => r.isLoading)
  const unavailable = results.some((r) => isApiStatus(r.error, 503))
  const failed = results.some((r) => r.isError)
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
      <TimeSeries
        label={t('customDashboards.panel.chart', {
          title: panel.title,
          metric: metricLabel,
          tests: testIDs.map(testName).join(', '),
        })}
        timestamps={aligned.timestamps}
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

function StatPanel({ metric }: { metric: CustomStatMetric }) {
  const { t, locale } = useI18n()
  const incidents = useIncidents(metric === 'open_incidents')
  const alerts = useActiveAlerts()
  const agents = useAgents()
  const tests = useAllTests()
  const source = {
    open_incidents: {
      loading: incidents.isLoading,
      failed: incidents.isError,
      value: incidents.data?.filter((i) => i.status === 'open').length,
    },
    firing_alerts: {
      loading: alerts.isLoading,
      failed: alerts.isError,
      value: alerts.data?.items.length,
    },
    failing_tests: {
      loading: tests.isLoading,
      failed: tests.isError,
      value: tests.data?.filter(
        (test) => test.enabled !== false && test.health?.state === 'failing',
      ).length,
    },
    agents_online: {
      loading: agents.isLoading,
      failed: agents.isError,
      value: agents.data
        ? flattenAgents(agents.data.pages).filter((a) => a.status === 'online').length
        : undefined,
    },
  }[metric]
  if (source.loading) return <LoadingState />
  if (source.failed || source.value === undefined)
    return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const value = source.value
  const tone = metric === 'agents_online' ? 'success' : value > 0 ? 'danger' : 'success'
  return (
    <div className={styles.stat}>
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
  if (alerts.isError) return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const wanted = new Set(testIDs)
  const rows = (alerts.data?.items ?? []).filter(
    (a) => wanted.size === 0 || wanted.has(a.labels?.test_id ?? ''),
  )
  if (rows.length === 0) {
    return <EmptyState headingLevel={3} icon="check" title={t('customDashboards.panel.noAlerts')} />
  }
  return (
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
  )
}

function FlowTopPanel({ window }: { window: CustomDashboardWindow }) {
  const { t, locale } = useI18n()
  const flows = useFlowTop('pair', window, 10)
  if (flows.isLoading) return <LoadingState />
  if (flows.isError) return <p className={styles.error}>{t('customDashboards.panel.error')}</p>
  const rows = flows.data?.items ?? []
  if (rows.length === 0) return <p className={styles.note}>{t('customDashboards.panel.noFlows')}</p>
  return (
    <Table<FlowTopRow>
      caption={t('customDashboards.kind.flow_top')}
      rows={rows}
      rowKey={(r) => r.key}
      columns={[
        { key: 'pair', header: t('customDashboards.col.pair'), render: (r) => r.key },
        {
          key: 'bytes',
          header: t('customDashboards.col.bytes'),
          render: (r) => bytesLabel(r.bytes, locale),
        },
      ]}
    />
  )
}
