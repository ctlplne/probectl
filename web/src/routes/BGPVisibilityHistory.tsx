// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useInfiniteQuery } from '@tanstack/react-query'
import { apiFetch } from '../api/client'
import type { BGPVisibilityHistory as History, BGPVisibilityObservation } from '../api/sdk.gen'
import { Button, ErrorState, LoadingState, Table, type Column } from '../components'
import { DateTime } from '../time/DateTime'
import styles from './planes.module.css'

const columns: Column<BGPVisibilityObservation>[] = [
  { key: 'time', header: 'Observed', render: (item) => <DateTime value={item.observed_at} /> },
  { key: 'collector', header: 'Collector', render: (item) => item.collector },
  {
    key: 'visible',
    header: 'Visibility',
    render: (item) => {
      if (item.counts)
        return `${item.counts.visible_peers} of ${item.counts.eligible_peers} eligible peers`
      switch (item.availability) {
        case 'archive_gap':
          return 'Archive gap'
        case 'session_change':
          return 'Collector session changed'
        case 'empty_cohort':
          return 'No eligible peers'
        default:
          return 'Unavailable'
      }
    },
  },
  {
    key: 'origins',
    header: 'Observed origins',
    render: (item) =>
      item.counts?.origins.length
        ? item.counts.origins.map((origin) => `AS${origin.asn} (${origin.peers})`).join(', ')
        : '—',
  },
]

/** Every recorded look at one prefix: how many networks saw it, and from whom. */
export function BGPVisibilityHistory({
  tenant,
  monitorID,
  prefix,
}: {
  tenant: string
  monitorID: string
  prefix: string
}) {
  const history = useInfiniteQuery({
    queryKey: ['bgp', 'visibility', tenant, monitorID, 'history'],
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const path = `/bgp/visibility/${encodeURIComponent(monitorID)}`
      return apiFetch<History>(pageParam ? `${path}?cursor=${encodeURIComponent(pageParam)}` : path)
    },
    getNextPageParam: (page) => page.next_cursor,
  })
  if (history.isPending) return <LoadingState label="Loading visibility history…" />
  if (history.isError) return <ErrorState description="Could not load visibility history." />
  return (
    <div className={styles.visualStack}>
      <Table
        caption={`Collector coverage for ${prefix}`}
        columns={columns}
        rows={history.data.pages.flatMap((page) => page.items)}
        rowKey={(item) => `${item.source}/${item.collector}/${item.observed_at}`}
        empty="Waiting for a complete collector archive."
      />
      {history.hasNextPage && (
        <Button
          variant="secondary"
          disabled={history.isFetchingNextPage}
          onClick={() => void history.fetchNextPage()}
        >
          Load earlier observations
        </Button>
      )}
    </div>
  )
}
