// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQueries, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'
import { putAlertQuerySource, type AlertRule, type AlertRuleInput } from './alerts'
import type { FlowQueryViewDefinition, SavedFlowQueryView } from './flowViews'
import type {
  AlertQueryCondition,
  AlertQuerySourceInput,
  AlertQuerySourceState,
  FlowDDoSAssessment,
} from './sdk.gen'

const JSON_BODY = { 'Content-Type': 'application/json' }

/** A rule about traffic, with the flow view that it reads. */
export interface TrafficRule {
  name: string
  severity: AlertRule['severity']
  /** Notification channels, by id. */
  channels: string[]
  every: number
  view: FlowQueryViewDefinition
  condition: (view: SavedFlowQueryView) => AlertQueryCondition
}

/** Saves the view and the rule together: when the rule is refused, the view goes too. */
export function useCreateTrafficRule() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: async (rule: TrafficRule) => {
      const view = await apiFetch<SavedFlowQueryView>('/explorer/flow-views', {
        method: 'POST',
        headers: JSON_BODY,
        body: JSON.stringify({ definition: rule.view }),
      })
      try {
        return await apiFetch<AlertRule>('/alerts', {
          method: 'POST',
          headers: JSON_BODY,
          body: JSON.stringify({
            name: rule.name,
            severity: rule.severity,
            channels: rule.channels.map((channel_id) => ({ type: 'saved', channel_id })),
            query_source: {
              view_id: view.id,
              view_version: view.version,
              every_seconds: rule.every,
              condition: rule.condition(view),
            },
          }),
        })
      } catch (refused) {
        await dropView(view.id, view.version)
        throw refused
      }
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['alerts'] })
      void client.invalidateQueries({ queryKey: ['explorer', 'flow-views'] })
    },
  })
}

function dropView(id: string, version: string): Promise<void> {
  return apiFetch<void>(
    `/explorer/flow-views/${encodeURIComponent(id)}?version=${encodeURIComponent(version)}`,
    { method: 'DELETE' },
  ).catch(() => undefined)
}

/** What each of these rules reads and judges. */
export function useRuleSources(rules: AlertRule[]) {
  return useQueries({
    queries: rules.map((rule) => ({
      queryKey: ['alerts', 'source', rule.id, rule.updated_at],
      staleTime: 300_000,
      queryFn: () =>
        apiFetch<AlertQuerySourceState>(
          `/alerts/rules/${encodeURIComponent(rule.id)}/query-source`,
        ),
    })),
  })
}

/** How the traffic to each protected network looked in the last full minute. */
export function useAttackAssessments(sources: AlertQuerySourceState[], enabled: boolean) {
  return useQueries({
    queries: sources.map((state) => ({
      queryKey: ['alerts', 'assessment', state.rule_id, state.rule_updated_at],
      enabled: enabled && Boolean(state.source),
      refetchInterval: 60_000,
      retry: false,
      queryFn: () =>
        apiFetch<FlowDDoSAssessment>(
          `/explorer/flow-views/${encodeURIComponent(state.source?.view_id ?? '')}/ddos-assessment`,
          {
            method: 'POST',
            headers: JSON_BODY,
            body: JSON.stringify(state.source?.condition.ddos),
          },
        ),
    })),
  })
}

/** What a change of a rule sends back: everything that belongs to whoever writes it. */
function editable(rule: AlertRule): AlertRuleInput {
  return {
    name: rule.name,
    enabled: rule.enabled,
    metric: rule.metric,
    match: rule.match,
    type: rule.type,
    comparison: rule.comparison,
    threshold: rule.threshold,
    for_n: rule.for_n,
    renotify_seconds: rule.renotify_seconds,
    severity: rule.severity,
    channels: rule.channels,
  }
}

/** Changes a rule: on or off, its name, who is told, and what it reads and judges. */
export function useChangeTrafficRule() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: async ({
      rule,
      change,
      source,
    }: {
      rule: AlertRule
      change: Partial<AlertRuleInput>
      source?: { tenant: string; input: AlertQuerySourceInput }
    }) => {
      if (source)
        await putAlertQuerySource(
          source.tenant,
          rule.id,
          source.input,
          new AbortController().signal,
        )
      return apiFetch<AlertRule>(`/alerts/${encodeURIComponent(rule.id)}`, {
        method: 'PUT',
        headers: JSON_BODY,
        body: JSON.stringify({ ...editable(rule), ...change }),
      })
    },
    onSuccess: () => client.invalidateQueries({ queryKey: ['alerts'] }),
  })
}

/** Removes a rule and the view that was made for it. */
export function useRemoveTrafficRule() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: async ({
      rule,
      view,
    }: {
      rule: AlertRule
      view?: { id: string; version: string }
    }) => {
      await apiFetch<void>(`/alerts/${encodeURIComponent(rule.id)}`, { method: 'DELETE' })
      if (view) await dropView(view.id, view.version)
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['alerts'] })
      void client.invalidateQueries({ queryKey: ['explorer', 'flow-views'] })
    },
  })
}
