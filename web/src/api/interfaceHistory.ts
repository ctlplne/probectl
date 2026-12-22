// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useQuery } from '@tanstack/react-query'
import {
  fetchMetricSeries,
  retryMetricSeries,
  type CustomDashboardWindow,
  type MetricSeries,
} from './customDashboards'

export interface InterfaceOf {
  device: string
  ifIndex: number
  ifName: string
}

/** What one interface did over a window, as the collector derived it poll by poll. */
export interface InterfaceHistory {
  in: MetricSeries
  out: MetricSeries
  errors: MetricSeries
}

// A label value is quoted text in a selector.
const quoted = (value: string) => `"${value.replace(/["\\]/g, '\\$&')}"`

export function useInterfaceHistory(of: InterfaceOf, window: CustomDashboardWindow) {
  return useQuery({
    queryKey: ['device', 'interface-history', of.device, of.ifIndex, of.ifName, window],
    refetchInterval: 30_000,
    retry: retryMetricSeries,
    queryFn: async ({ signal }): Promise<InterfaceHistory> => {
      // A streamed interface has its name alone, a polled one its number too.
      const labels = [
        `device=${quoted(of.device)}`,
        ...(of.ifName ? [`if_name=${quoted(of.ifName)}`] : []),
        `if_index=~${quoted(of.ifName ? `${of.ifIndex || '.+'}|` : String(of.ifIndex))}`,
      ].join(',')
      // Polled and streamed, it has two series; the finer one says more.
      const one = async (metric: string) =>
        (await fetchMetricSeries(`probectl_device_if_${metric}{${labels}}`, window, signal)).reduce(
          (best, next) => (next.points.length > best.points.length ? next : best),
          { labels: {}, points: [] },
        )
      const [into, out, errors] = await Promise.all([
        one('in_bits_per_second'),
        one('out_bits_per_second'),
        one('errors_increase'),
      ])
      return { in: into, out, errors }
    },
  })
}
