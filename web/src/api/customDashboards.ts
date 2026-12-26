// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch, isApiStatus } from './client'

/** Custom dashboards (blind test G4): boards a user builds from panels. */
export type CustomPanelKind =
  | 'verdict'
  | 'test_state'
  | 'test_metric'
  | 'test_grid'
  | 'stat'
  | 'alerts'
  | 'flow_top'
  | 'flow_chart'
export type CustomTestMetric = 'latency' | 'availability' | 'loss' | 'rtt'
/** What the history of one test shows: a call has a quality as well. */
export type TestMeasure = CustomTestMetric | 'connect' | 'quality' | 'jitter'
export type CustomStatMetric =
  'open_incidents' | 'firing_alerts' | 'failing_tests' | 'agents_online'
/** What a traffic panel splits the traffic by. */
export type CustomTrafficBy = 'src' | 'dst' | 'pair' | 'port' | 'as_name' | 'site'
export type CustomDashboardWindow = '15m' | '1h' | '6h' | '24h'

export interface CustomDashboardPanel {
  id: string
  kind: CustomPanelKind
  title: string
  width?: 'half' | 'full'
  metric?: CustomTestMetric | CustomStatMetric | CustomTrafficBy
  test_ids?: string[]
}

export interface CustomDashboardLayout {
  window: CustomDashboardWindow
  panels: CustomDashboardPanel[]
}

export interface CustomDashboard {
  id: string
  tenant_id: string
  owner_id: string
  name: string
  shared: boolean
  layout: CustomDashboardLayout
  created_at: string
  updated_at: string
}

export interface CustomDashboardRequest {
  name: string
  shared: boolean
  layout: CustomDashboardLayout
}

const key = ['custom-dashboards']

export function useCustomDashboards() {
  return useQuery({
    queryKey: key,
    queryFn: () =>
      apiFetch<{ items: CustomDashboard[] }>('/custom-dashboards').then((r) => r.items),
  })
}

export function useCustomDashboard(
  id: string | undefined,
  refetchInterval: number | false = false,
) {
  const boardID = id ?? ''
  return useQuery({
    queryKey: [...key, boardID],
    enabled: boardID !== '',
    refetchInterval,
    queryFn: () => apiFetch<CustomDashboard>(`/custom-dashboards/${encodeURIComponent(boardID)}`),
    retry: (failureCount, error) => failureCount < 1 && !isApiStatus(error, 404),
  })
}

/** The code for a screen that shows a board and stays signed in. */
export function useCreateScreen(boardID: string) {
  return useMutation({
    mutationFn: (request: { name: string; expires_in_days: number }) =>
      apiFetch<{ code: string; code_expires_at: string }>(
        `/custom-dashboards/${encodeURIComponent(boardID)}/screens`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(request),
        },
      ),
  })
}

/** Saving is audited by the server and needs metrics.write; only the owner
 * can replace a board. */
export function useSaveCustomDashboard() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, request }: { id?: string; request: CustomDashboardRequest }) =>
      id
        ? apiFetch<CustomDashboard>(`/custom-dashboards/${encodeURIComponent(id)}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(request),
          })
        : apiFetch<CustomDashboard>('/custom-dashboards', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(request),
          }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

export function useDeleteCustomDashboard() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/custom-dashboards/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  })
}

/** The probe series each test measurement charts, and how to scale it. */
export const TEST_METRIC_SERIES: Record<TestMeasure, { series: string; scale: number }> = {
  latency: { series: 'probectl_probe_duration_seconds', scale: 1000 },
  availability: { series: 'probectl_probe_success', scale: 100 },
  loss: { series: 'probectl_probe_loss_ratio', scale: 100 },
  rtt: { series: 'probectl_probe_rtt_avg_ms', scale: 1 },
  connect: { series: 'probectl_probe_connect_avg_ms', scale: 1 },
  quality: { series: 'probectl_probe_voice_mos', scale: 1 },
  jitter: { series: 'probectl_probe_voice_jitter_ms', scale: 1 },
}

export const WINDOW_MS: Record<CustomDashboardWindow, number> = {
  '15m': 15 * 60_000,
  '1h': 60 * 60_000,
  '6h': 6 * 60 * 60_000,
  '24h': 24 * 60 * 60_000,
}

export const WINDOW_STEP_SECONDS: Record<CustomDashboardWindow, number> = {
  '15m': 15,
  '1h': 60,
  '6h': 300,
  '24h': 900,
}

interface PromMatrix {
  status: string
  data?: { result?: { metric: Record<string, string>; values: [number, string][] }[] }
}

export interface PanelSeries {
  testID: string
  agentID: string
  points: { ts: number; value: number }[]
}

export interface MetricSeries {
  labels: Record<string, string>
  points: { ts: number; value: number }[]
}

/** fetchMetricSeries reads a selector's series over the window from the
 * tenant-scoped metric store, the same series alerts evaluate. The server
 * forces the caller's tenant onto the selector. */
export async function fetchMetricSeries(
  selector: string,
  window: CustomDashboardWindow,
  signal: AbortSignal,
): Promise<MetricSeries[]> {
  const end = Math.floor(Date.now() / 1000)
  return fetchMetricRange(
    selector,
    { from: end - WINDOW_MS[window] / 1000, to: end, step: WINDOW_STEP_SECONDS[window] },
    signal,
  )
}

/** fetchMetricRange reads a selector's series between two times, all in seconds. */
export async function fetchMetricRange(
  selector: string,
  { from, to, step }: { from: number; to: number; step: number },
  signal?: AbortSignal,
): Promise<MetricSeries[]> {
  const params = new URLSearchParams({
    query: selector,
    start: String(from),
    end: String(to),
    step: String(step),
  })
  const body = await apiFetch<PromMatrix>(`/grafana/api/v1/query_range?${params.toString()}`, {
    signal,
  })
  return (body.data?.result ?? []).map((r) => ({
    labels: r.metric,
    points: r.values
      .map(([ts, raw]) => ({ ts: ts * 1000, value: Number(raw) }))
      .filter((p) => Number.isFinite(p.value)),
  }))
}

export const retryMetricSeries = (failureCount: number, error: unknown) =>
  failureCount < 1 && ![403, 404, 503].some((status) => isApiStatus(error, status))

/** A test that is given another target goes on as a new stored series. A reader sees one line for each
 * agent: the newer series wins where both have a value, because the store repeats the last value of
 * one that ended for some minutes. */
export function onePerAgent(series: PanelSeries[]): PanelSeries[] {
  const lines = new Map<string, PanelSeries & { at: Map<number, number> }>()
  const began = (one: PanelSeries) => one.points[0]?.ts ?? 0
  for (const one of [...series].sort((a, b) => began(a) - began(b))) {
    const line = lines.get(one.agentID) ?? { ...one, at: new Map<number, number>() }
    one.points.forEach(({ ts, value }) => line.at.set(ts, value))
    lines.set(one.agentID, line)
  }
  return [...lines.values()].map(({ testID, agentID, at }) => ({
    testID,
    agentID,
    points: [...at].sort(([a], [b]) => a - b).map(([ts, value]) => ({ ts, value })),
  }))
}

/** What a test measured between two times, with a line for each agent. The store keeps one value of each
 * run; whoever asks at the pace of the test gets them all. */
export async function fetchTestRange(
  testID: string,
  metric: TestMeasure,
  range: { from: number; to: number; step: number },
  signal?: AbortSignal,
): Promise<PanelSeries[]> {
  const { series, scale } = TEST_METRIC_SERIES[metric]
  const found = await fetchMetricRange(`${series}{test_id="${testID}"}`, range, signal)
  return onePerAgent(
    found.map((r) => ({
      testID,
      agentID: r.labels.agent_id ?? '',
      points: r.points.map((p) => ({ ts: p.ts, value: p.value * scale })),
    })),
  )
}

/** testMetricSeriesQuery reads one test's measurement over the window. */
export function testMetricSeriesQuery(
  testID: string,
  metric: TestMeasure,
  window: CustomDashboardWindow,
) {
  const { series, scale } = TEST_METRIC_SERIES[metric]
  return {
    queryKey: ['custom-dashboards', 'series', testID, metric, window],
    refetchInterval: 30_000,
    retry: retryMetricSeries,
    queryFn: async ({ signal }: { signal: AbortSignal }): Promise<PanelSeries[]> =>
      onePerAgent(
        (await fetchMetricSeries(`${series}{test_id="${testID}"}`, window, signal)).map((r) => ({
          testID,
          agentID: r.labels.agent_id ?? '',
          points: r.points.map((p) => ({ ts: p.ts, value: p.value * scale })),
        })),
      ),
  }
}

/** flowRateQuery reads the largest traffic over the window, in bits a second. */
export function flowRateQuery(by: CustomTrafficBy, window: CustomDashboardWindow) {
  return {
    queryKey: ['custom-dashboards', 'traffic', by, window],
    refetchInterval: 30_000,
    retry: retryMetricSeries,
    queryFn: ({ signal }: { signal: AbortSignal }) =>
      fetchMetricSeries(`probectl_flow_bits_per_second{by="${by}"}`, window, signal),
  }
}

/** alignSeries puts every series on one shared, step-bucketed time axis (the
 * chart needs aligned columns); a bucket keeps its newest sample. */
export function alignSeries(series: Pick<MetricSeries, 'points'>[], window: CustomDashboardWindow) {
  const step = WINDOW_STEP_SECONDS[window] * 1000
  const buckets = new Set<number>()
  const perSeries = series.map((s) => {
    const byBucket = new Map<number, number>()
    for (const p of s.points) {
      const b = Math.floor(p.ts / step) * step
      byBucket.set(b, p.value)
      buckets.add(b)
    }
    return byBucket
  })
  const timestamps = [...buckets].sort((a, b) => a - b)
  return {
    timestamps,
    values: perSeries.map((byBucket) => timestamps.map((b) => byBucket.get(b) ?? null)),
  }
}
