// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import type {
  NotificationChannel,
  NotificationChannelInput,
  NotificationChannelList,
  NotificationChannelTest,
} from './sdk.gen'

const KEY = ['notification-channels']

/** Where this tenant hears from probectl. */
export function useNotificationChannels(enabled = true) {
  return useQuery({
    queryKey: KEY,
    enabled,
    queryFn: () => apiFetch<NotificationChannelList>('/notification-channels'),
  })
}

export function useSaveNotificationChannel() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, input }: { id?: string; input: NotificationChannelInput }) => {
      const body = {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }
      return id
        ? apiFetch<NotificationChannel>(`/notification-channels/${encodeURIComponent(id)}`, {
            method: 'PUT',
            ...body,
          })
        : apiFetch<NotificationChannel>('/notification-channels', { method: 'POST', ...body })
    },
    onSuccess: () => client.invalidateQueries({ queryKey: KEY }),
  })
}

export function useRemoveNotificationChannel() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) =>
      apiFetch<void>(`/notification-channels/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => client.invalidateQueries({ queryKey: KEY }),
  })
}

/** Sends one message: that the channel works, or the summary it gets. The error says why it
 * did not arrive. */
export function useTestNotificationChannel() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, message = 'test' }: { id: string; message?: 'test' | 'summary' }) =>
      apiFetch<NotificationChannelTest>(`/notification-channels/${encodeURIComponent(id)}/test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message }),
      }),
    onSettled: () => client.invalidateQueries({ queryKey: KEY }),
  })
}
