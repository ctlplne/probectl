// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { Agent } from '../api/agents'
import { Select } from '../components'
import { agentTestProblem, useAgentList, type AgentTestChoice } from './agentTests'
import styles from './pages.module.css'

/**
 * AgentTestFields picks an agent test's agents: the agent it tests toward,
 * the agents that probe it, and whether the target probes back. Each agent
 * shows the address it advertised, so an operator sees what will be probed.
 */
export function AgentTestFields({
  value,
  onChange,
}: {
  value: AgentTestChoice
  onChange: (next: AgentTestChoice) => void
}) {
  const { agents, more, loading, failed } = useAgentList()
  const sources = agents.filter((a) => a.id !== value.target)
  const problem = agentTestProblem(value)

  function toggle(id: string, on: boolean) {
    const next = on ? [...value.sources, id] : value.sources.filter((s) => s !== id)
    onChange({ ...value, sources: next })
  }

  if (failed) {
    return (
      <p className={styles.fieldHint} role="status">
        Could not load your agents. Choosing them needs the agent.read permission.
      </p>
    )
  }
  if (!loading && agents.length < 2) {
    return (
      <p className={styles.fieldHint} role="status">
        An agent test needs two enrolled agents. Enroll another agent first.
      </p>
    )
  }
  return (
    <>
      <Select
        label="Target agent"
        value={value.target}
        onChange={(e) =>
          onChange({
            ...value,
            target: e.target.value,
            sources: value.sources.filter((s) => s !== e.target.value),
          })
        }
        options={[
          { value: '', label: loading ? 'Loading agents…' : 'Choose an agent' },
          ...agents.map((a) => ({ value: a.id, label: agentOption(a) })),
        ]}
      />
      <fieldset className={styles.agentSources}>
        <legend className={styles.agentSourcesLegend}>Probe from</legend>
        {sources.map((a) => (
          <label key={a.id} className={styles.checkboxLabel}>
            <input
              type="checkbox"
              checked={value.sources.includes(a.id)}
              onChange={(e) => toggle(a.id, e.target.checked)}
            />
            <span>{agentOption(a)}</span>
          </label>
        ))}
        {more ? (
          <p className={styles.fieldHint}>
            Showing the first {agents.length} agents. Create the test from the CLI or API to name
            any other agent.
          </p>
        ) : null}
      </fieldset>
      <Select
        label="Direction"
        value={value.direction}
        onChange={(e) =>
          onChange({ ...value, direction: e.target.value === 'both' ? 'both' : 'one_way' })
        }
        options={[
          { value: 'one_way', label: 'One way: each source to the target' },
          { value: 'both', label: 'Both ways: the target probes back (one source)' },
        ]}
      />
      <p className={styles.fieldHint} role={problem ? 'status' : undefined}>
        {problem ||
          'Each source pings the target agent and traces the route to it. Agents on a private network also need Allow private targets.'}
      </p>
    </>
  )
}

function agentOption(a: Agent): string {
  return a.advertise_address ? `${a.name} (${a.advertise_address})` : `${a.name} (no address yet)`
}
