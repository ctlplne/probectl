// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo } from 'react'
import { useAgents, type Agent } from '../api/agents'

/** The agents an agent test names, and which way it probes. */
export interface AgentTestChoice {
  target: string
  sources: string[]
  direction: 'one_way' | 'both'
}

export const MAX_SOURCE_AGENTS = 20

export const emptyAgentTest: AgentTestChoice = { target: '', sources: [], direction: 'one_way' }

/** agentTestProblem says why a choice cannot be saved yet, or '' when it can. */
export function agentTestProblem(choice: AgentTestChoice): string {
  if (!choice.target) return 'Choose the agent at the far end.'
  if (choice.sources.length === 0) return 'Choose at least one agent to start from.'
  if (choice.sources.length > MAX_SOURCE_AGENTS)
    return `Choose at most ${MAX_SOURCE_AGENTS} agents to start from.`
  if (choice.direction === 'both' && choice.sources.length !== 1)
    return 'Both ways needs exactly one agent to probe from.'
  return ''
}

/** The params an agent test carries (testspec.AgentType). */
export function agentTestParams(choice: AgentTestChoice): Record<string, string> {
  return { source_agents: [...choice.sources].sort().join(','), direction: choice.direction }
}

/** The names of all agents and collectors, by their ID. Empty until they are read. */
export function useAgentNames(enabled = true): ReadonlyMap<string, string> {
  // api-error-covered: query — without the names a page shows what it knows by itself
  const query = useAgents(enabled)
  return useMemo(
    () =>
      new Map(
        (query.data?.pages ?? []).flatMap((page) =>
          page.items.map((agent) => [agent.id, agent.name] as const),
        ),
      ),
    [query.data],
  )
}

/** The tenant's agents that run tests, from every page loaded so far. */
export function useAgentList(enabled = true): {
  agents: Agent[]
  more: boolean
  loading: boolean
  failed: boolean
} {
  const query = useAgents(enabled)
  const agents = useMemo(
    () =>
      (query.data?.pages ?? [])
        .flatMap((page) => page.items)
        // A collector is listed with the agents, and never runs a test.
        .filter((agent) => !agent.capabilities?.includes('collector')),
    [query.data],
  )
  return {
    agents,
    more: Boolean(query.hasNextPage),
    loading: query.isPending,
    failed: query.isError,
  }
}

/** agentTestSummary names an agent test's agents in words, for lists. */
export function agentTestSummary(
  test: { target?: string; params?: Record<string, string> },
  names: ReadonlyMap<string, string>,
): string {
  const name = (id: string) => names.get(id) ?? id
  const sources = (test.params?.source_agents ?? '').split(',').filter(Boolean).map(name)
  const target = name(test.target ?? '')
  if (test.params?.measure === 'voice') return `calls from ${sources.join(', ')} to ${target}`
  if (test.params?.direction === 'both' && sources.length === 1) {
    return `between ${sources[0]} and ${target}, both ways`
  }
  return `from ${sources.join(', ')} to ${target}`
}
