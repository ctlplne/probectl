// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type { Test, TestList, TestRequest } from './sdk.gen'

export type { Test } from './sdk.gen'
export type TestInput = Omit<TestRequest, 'type'> & { type: string }

const key = ['tests'] as const
const discoveryKey = ['ai', 'discover'] as const
const pageSize = 50

/** The tests with their health. A page that shows how they are doing asks again every so often. */
export function useTests(enabled = true, refetchInterval: number | false = false) {
  const query = useInfiniteQuery({
    queryKey: key,
    enabled,
    refetchInterval,
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const cursor = typeof pageParam === 'string' ? pageParam : ''
      const params = new URLSearchParams({ limit: String(pageSize) })
      if (cursor) params.set('after', cursor)
      return apiFetch<TestList>(`/tests?${params}`)
    },
    getNextPageParam: (lastPage) => lastPage.next_cursor || undefined,
  })
  return {
    ...query,
    data: query.data?.pages.flatMap((page) => page.items),
  }
}

export const testQuery = (id: string) => ({
  queryKey: [...key, id],
  queryFn: () => apiFetch<Test>(`/tests/${encodeURIComponent(id)}`),
  enabled: id.length > 0,
})

export function useTest(id: string) {
  return useQuery(testQuery(id))
}

export function useCreateTest() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (input: TestInput) =>
      apiFetch<Test>('/tests', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: key }),
        qc.invalidateQueries({ queryKey: discoveryKey }),
      ]),
  })
}

export function useUpdateTest() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: TestInput }) =>
      apiFetch<Test>(`/tests/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  })
}

export function useDeleteTest() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => apiFetch<void>(`/tests/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  })
}
