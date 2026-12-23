// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '../auth/useAuth'
import { apiFetch } from './client'
import type { PublicDataList, PublicDataSource } from './sdk.gen'

export type PublicSource = PublicDataSource['source']

const KEY = ['public-data']

/** The shared public data sources, for whoever may see how the organization's data is governed. */
export function usePublicData() {
  const { permissions } = useAuth()
  return useQuery({
    queryKey: KEY,
    queryFn: () => apiFetch<PublicDataList>('/public-data'),
    enabled: permissions.includes('governance.read'),
    // While a source starts, a person waits for it.
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => item.on && item.status === 'starting')
        ? 3_000
        : 30_000,
  })
}

export function useSwitchPublicData() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ source, on }: { source: PublicSource; on: boolean }) =>
      apiFetch<PublicDataSource>(`/public-data/${encodeURIComponent(source)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ on }),
      }),
    onSuccess: () => client.invalidateQueries(), // what a source feeds is on many pages
  })
}
