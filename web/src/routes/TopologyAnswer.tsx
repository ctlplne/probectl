// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { WhatIfImpact } from '../api/topology'

/** The answer in one sentence, before the caveats and the lists. */
export function TopologyAnswer({ impact }: { impact: WhatIfImpact }) {
  const count = (list: unknown[], one: string, many: string) =>
    list.length > 0 ? [`${list.length} ${list.length === 1 ? one : many}`] : []
  const parts = [
    ...count(impact.broken_paths, 'path breaks', 'paths break'),
    ...count(impact.rerouted_paths, 'path takes another way', 'paths take another way'),
    ...count(impact.impacted_services, 'service is affected', 'services are affected'),
    ...count(impact.impacted_prefixes, 'prefix is affected', 'prefixes are affected'),
  ]
  return parts.length > 0 ? (
    <p>
      <strong>{parts.join(', ')}.</strong>
    </p>
  ) : null
}
