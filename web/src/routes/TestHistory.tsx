// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useAgentNames } from '../api/agents'
import {
  alignSeries,
  testMetricSeriesQuery,
  type CustomDashboardWindow,
  type TestMeasure,
} from '../api/customDashboards'
import type { Test } from '../api/tests'
import { LoadingState, Select } from '../components'
import { TimeSeries } from '../components/TimeSeries'
import { formatDecimal } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { roundTripOf } from './testForm'

const MEASURES: Record<TestMeasure, { label: string; unit: string; range?: [number, number] }> = {
  latency: { label: 'How long it took', unit: 'ms' },
  availability: { label: 'How often it worked', unit: '%', range: [0, 100] },
  loss: { label: 'Packets lost', unit: '%' },
  rtt: { label: 'Round trip', unit: 'ms' },
  connect: { label: 'Time to connect', unit: 'ms' },
  quality: { label: 'How a call would sound', unit: 'out of 5', range: [1, 5] },
  jitter: { label: 'How unevenly packets came (jitter)', unit: 'ms' },
}

const WINDOWS: { value: CustomDashboardWindow; label: string }[] = [
  { value: '15m', label: 'Last 15 minutes' },
  { value: '1h', label: 'Last hour' },
  { value: '6h', label: 'Last 6 hours' },
  { value: '24h', label: 'Last 24 hours' },
]

/** What there is to see of a test, the most telling first. */
function measuresOf(test: Test): TestMeasure[] {
  if (test.type === 'voice' || test.params?.measure === 'voice')
    return ['quality', 'jitter', 'rtt', 'loss', 'availability']
  const roundTrip = roundTripOf(test)
  return roundTrip ? [roundTrip, 'loss', 'availability'] : ['latency', 'availability']
}

/** One test over time, with a line for each agent that runs it. */
export function TestHistory({ test }: { test: Test }) {
  const { locale } = useI18n()
  const measures = measuresOf(test)
  const [measure, setMeasure] = useState(measures[0])
  const [window, setWindow] = useState<CustomDashboardWindow>('1h')
  // api-error-covered: names — the ID stays
  const names = useAgentNames()
  const history = useQuery(testMetricSeriesQuery(test.id, measure, window))
  const series = useMemo(
    () => (history.data ?? []).filter((one) => one.points.length > 0),
    [history.data],
  )
  const aligned = useMemo(() => alignSeries(series, window), [series, window])
  const { label, unit, range } = MEASURES[measure]

  return (
    <section aria-label={`${test.name} over time`} className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <Select
          label="Show"
          value={measure}
          onChange={(event) => setMeasure(event.target.value as TestMeasure)}
          options={measures.map((value) => ({ value, label: MEASURES[value].label }))}
        />
        <Select
          label="Over"
          value={window}
          onChange={(event) => setWindow(event.target.value as CustomDashboardWindow)}
          options={WINDOWS}
        />
      </div>
      {history.isPending ? (
        <LoadingState label="Loading the history…" />
      ) : history.isError ? (
        <p className="text-data text-muted-foreground" role="status">
          The history cannot be read right now. The latest results below are complete.
        </p>
      ) : series.length === 0 ? (
        <p className="text-data text-muted-foreground" role="status">
          Nothing in this range yet. The first points show within a minute of the first run.
        </p>
      ) : (
        <TimeSeries
          label={`${label}: ${test.name}, by agent`}
          timestamps={aligned.timestamps}
          plotHeight="calc(var(--space-8) * 6)"
          yRange={range}
          series={series.map((one, index) => ({
            label: names.get(one.agentID) ?? one.agentID,
            values: aligned.values[index],
            colorIndex: index,
          }))}
          formatValue={(value) =>
            `${formatDecimal(value, locale, { maximumFractionDigits: 1 })} ${unit}`
          }
        />
      )}
    </section>
  )
}
