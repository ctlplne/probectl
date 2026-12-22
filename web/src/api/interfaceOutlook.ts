// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useQuery } from '@tanstack/react-query'
import { apiFetch } from './client'

export interface InterfaceOutlook {
  agent_id?: string
  device: string
  device_name?: string
  if_index?: string
  if_name?: string
  /** reached: over the threshold now. filling: within a year. young: too few days. */
  state: 'reached' | 'filling' | 'steady' | 'young'
  busy_percent: number
  percent_per_week: number
  days: number
  reaches_at?: string
}

export interface InterfaceOutlookList {
  items: InterfaceOutlook[]
  metrics_running: boolean
  threshold_percent: number
  history_days: number
  need_days: number
  /** Present when metrics are kept in memory, and so not for long. */
  kept_hours?: number
}

export function useInterfaceOutlook(threshold: number, enabled = true) {
  return useQuery({
    queryKey: ['device', 'interface-outlook', threshold],
    enabled,
    queryFn: () =>
      apiFetch<InterfaceOutlookList>(`/device/interface-outlook?threshold=${threshold}`),
  })
}
