// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import {
  useInfiniteQuery,
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
  type UseQueryResult,
} from '@tanstack/react-query'
import { apiFetch } from './client'
import type {
  CreateCanonicalEntityInput,
  EntityNetworkPrefixInput,
  CreateEntityContextInput,
  EntityContext,
  EntityContextPage,
  EntityPathContextBinding,
  EntityEvidencePage,
  EntityLinkPage,
  EntityPage,
  EntityRecord,
  EntityResolution,
  EntitySourceAssignment,
} from './sdk.gen'

export type {
  EntityContext,
  EntityContextPage,
  EntityEvidencePage,
  EntityEvidenceRecord,
  EntityLinkPage,
  EntityLinkRecord,
  EntityPage,
  EntityRecord,
  EntityResolution,
  EntitySourceAssignment,
} from './sdk.gen'

const PAGE_SIZE = 100

function jsonInit(method: string, body: unknown): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
}

export function useEntityContexts(tenantID: string, enabled = true) {
  return useInfiniteQuery({
    queryKey: ['entity-contexts', tenantID],
    enabled,
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const query = new URLSearchParams({ limit: String(PAGE_SIZE) })
      if (pageParam) query.set('cursor', pageParam)
      return apiFetch<EntityContextPage>(`/entity-contexts?${query.toString()}`)
    },
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
}

export function useAssignPathTestContext(tenantID: string, testID: string | undefined) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (contextID: string) =>
      apiFetch<EntityPathContextBinding>(
        `/tests/${encodeURIComponent(testID ?? '')}/entity-context`,
        jsonInit('PUT', { context_id: contextID }),
      ),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['path-entities', tenantID, testID] })
    },
  })
}

export function useCanonicalEntities(tenantID: string, contextID: string) {
  return useInfiniteQuery({
    queryKey: ['canonical-entities', tenantID, contextID],
    enabled: Boolean(contextID),
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const query = new URLSearchParams({ context_id: contextID, limit: String(PAGE_SIZE) })
      if (pageParam) query.set('cursor', pageParam)
      return apiFetch<EntityPage>(`/entities?${query.toString()}`)
    },
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
}

export function useCanonicalEntity(tenantID: string, contextID: string, id: string) {
  return useQuery({
    queryKey: ['canonical-entity', tenantID, contextID, id],
    enabled: Boolean(contextID && id),
    queryFn: () =>
      apiFetch<EntityRecord>(
        `/entities/${encodeURIComponent(id)}?context_id=${encodeURIComponent(contextID)}`,
      ),
  })
}

function entityLabels(results: UseQueryResult<EntityRecord>[]) {
  const labels = new Map<string, string>()
  for (const result of results) if (result.data) labels.set(result.data.id, result.data.label)
  return labels
}

/** The registry's names for some of the context's entities, by ID; an entity
 * whose record does not load is simply absent. Shares useCanonicalEntity's
 * cache. */
export function useCanonicalEntityLabels(
  tenantID: string,
  contextID: string,
  ids: readonly string[],
): ReadonlyMap<string, string> {
  return useQueries({
    queries: ids.map((id) => ({
      queryKey: ['canonical-entity', tenantID, contextID, id],
      enabled: Boolean(contextID && id),
      queryFn: () =>
        apiFetch<EntityRecord>(
          `/entities/${encodeURIComponent(id)}?context_id=${encodeURIComponent(contextID)}`,
        ),
    })),
    combine: entityLabels,
  })
}

export function useCanonicalEvidence(tenantID: string, contextID: string, id: string) {
  return useInfiniteQuery({
    queryKey: ['canonical-evidence', tenantID, contextID, id],
    enabled: Boolean(contextID && id),
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const query = new URLSearchParams({ context_id: contextID, limit: String(PAGE_SIZE) })
      if (pageParam) query.set('cursor', pageParam)
      return apiFetch<EntityEvidencePage>(
        `/entities/${encodeURIComponent(id)}/evidence?${query.toString()}`,
      )
    },
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
}

export function useCanonicalLinks(tenantID: string, contextID: string, id: string) {
  return useInfiniteQuery({
    queryKey: ['canonical-links', tenantID, contextID, id],
    enabled: Boolean(contextID && id),
    initialPageParam: '',
    queryFn: ({ pageParam }) => {
      const query = new URLSearchParams({ context_id: contextID, limit: String(PAGE_SIZE) })
      if (pageParam) query.set('cursor', pageParam)
      return apiFetch<EntityLinkPage>(
        `/entities/${encodeURIComponent(id)}/links?${query.toString()}`,
      )
    },
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
}

export function useEntityResolution(
  tenantID: string,
  contextID: string,
  kind: string,
  value: string,
) {
  return useQuery({
    queryKey: ['entity-resolution', tenantID, contextID, kind, value],
    enabled: Boolean(contextID && kind && value),
    queryFn: () => {
      const query = new URLSearchParams({ context_id: contextID, kind, value })
      return apiFetch<EntityResolution>(`/entities/resolve?${query.toString()}`)
    },
  })
}

export function useCreateEntityContext(tenantID: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: CreateEntityContextInput) =>
      apiFetch<EntityContext>('/entity-contexts', jsonInit('POST', input)),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['entity-contexts', tenantID] }),
  })
}

export function useCreateCanonicalEntity(tenantID: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: CreateCanonicalEntityInput) =>
      apiFetch<EntityRecord>('/entities', jsonInit('POST', input)),
    onSuccess: (record) =>
      void client.invalidateQueries({
        queryKey: ['canonical-entities', tenantID, record.scope.context_id],
      }),
  })
}

export function useSetEntityNetworkPrefix(tenantID: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: EntityNetworkPrefixInput }) =>
      apiFetch<EntityRecord>(
        `/entities/${encodeURIComponent(id)}/network-prefix`,
        jsonInit('PUT', input),
      ),
    onSuccess: (record) =>
      Promise.all([
        client.invalidateQueries({
          queryKey: ['canonical-entity', tenantID, record.scope.context_id, record.id],
        }),
        client.invalidateQueries({
          queryKey: ['canonical-entities', tenantID, record.scope.context_id],
        }),
      ]),
  })
}

export function useAssignEntitySource(tenantID: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: EntitySourceAssignment) =>
      apiFetch<EntitySourceAssignment>('/entity-source-contexts', jsonInit('PUT', input)),
    onSuccess: (assignment) => {
      void client.invalidateQueries({
        queryKey: ['canonical-entities', tenantID, assignment.context_id],
      })
      void client.invalidateQueries({
        queryKey: ['entity-resolution', tenantID, assignment.context_id],
      })
    },
  })
}
