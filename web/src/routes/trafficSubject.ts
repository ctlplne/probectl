// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo } from 'react'
import { useFlowSenders, type FlowSender } from '../api/flowSenders'
import { useFlowQueryView } from '../api/flowViews'
import type { FlowFilter } from '../api/planes'
import { useAuth } from '../auth/useAuth'
import { pageFilters } from './trafficRule'

/** What a filter of the traffic page picks. A router goes by the name that somebody gave it. */
export const filterWords = ({ field, value }: FlowFilter, senders: FlowSender[]) =>
  field === 'exporter' ? (senders.find((each) => each.address === value)?.name ?? value) : value

/** What the saved query of a traffic rule is about: a router, a site, a network or a port. */
export function useTrafficSubject(viewID: string | undefined): string[] {
  const { tenant, user, permissions } = useAuth()
  const may = Boolean(viewID) && ['ai.query', 'flow.read'].every((one) => permissions.includes(one))
  // api-error-covered: view, senders — the page then says only what the incident itself names
  const view = useFlowQueryView(may ? viewID : undefined, `${tenant.id}:${user.id}`)
  const senders = useFlowSenders(may)
  return useMemo(() => {
    const routers = senders.data?.items ?? []
    const filters = view.data && pageFilters(view.data.definition.plan?.filter, routers)
    return (filters ?? []).map((filter) =>
      filter.field === 'port' ? `port ${filter.value}` : filterWords(filter, routers),
    )
  }, [senders.data, view.data])
}
