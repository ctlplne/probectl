// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/** Whether AI outside probectl may receive this tenant's data. */
export interface AIConsent {
  ai_remote_egress: boolean
}

const key = ['ai-consent']

/** Reading needs governance.read. */
export function useAIConsent(enabled = true) {
  return useQuery({ queryKey: key, enabled, queryFn: () => apiFetch<AIConsent>('/ai/consent') })
}

/** Changing it needs governance.write and is audited by the server. */
export function useSetAIConsent() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (allowed: boolean) =>
      apiFetch<AIConsent>('/ai/consent', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ai_remote_egress: allowed }),
      }),
    onSuccess: (saved) => client.setQueryData(key, saved),
  })
}
