// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useQuery } from '@tanstack/react-query'
import { apiFetch } from './client'
import type { PeeringCandidateList } from './sdk.gen'

/** The networks that most traffic goes to and comes from, and where to meet them. */
export function usePeeringCandidates(ownASN: string, window: string) {
  return useQuery({
    queryKey: ['flows', 'peering-candidates', ownASN, window],
    queryFn: () => {
      const query = new URLSearchParams({ window, limit: '25' })
      if (ownASN) query.set('own_asn', ownASN)
      return apiFetch<PeeringCandidateList>(`/flows/peering-candidates?${query.toString()}`)
    },
    refetchInterval: 300_000,
  })
}
