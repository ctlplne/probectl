// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect } from 'react'
import { useTests } from '../../api/tests'

const PAGE_SIZE = 50
const MAX_PAGES = 20

/** useAllTests loads every page of the tenant's tests (bounded at 1,000) so a
 * board can name its tests and say how they are doing. With an interval it asks
 * again, because that changes. */
export function useAllTests(enabled = true, refetchInterval: number | false = false) {
  // api-error-covered: tests — returned whole; every caller renders tests.isError
  const tests = useTests(enabled, refetchInterval)
  const { hasNextPage, isFetchingNextPage, fetchNextPage } = tests
  const pages = tests.data ? Math.ceil(tests.data.length / PAGE_SIZE) : 0
  useEffect(() => {
    if (hasNextPage && !isFetchingNextPage && pages < MAX_PAGES) void fetchNextPage()
  }, [hasNextPage, isFetchingNextPage, fetchNextPage, pages])
  return tests
}
