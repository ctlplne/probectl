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
  call = false,
  onChange,
}: {
  value: AgentTestChoice
  /** The agents call the target in place of pinging it. */
  call?: boolean
  onChange: (next: AgentTestChoice) => void
}) {
  const { agents, more, loading, failed } = useAgentList()
  const sources = agents.filter((a) => a.id !== value.target)
  const problem = agentTestProblem(value)

  function choose(target: string) {
    const others = agents.filter((a) => a.id !== target)
    // Between two agents there is nothing left to choose.
    const only = target && others.length === 1 && !more ? [others[0].id] : undefined
    onChange({ ...value, target, sources: only ?? value.sources.filter((id) => id !== target) })
  }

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
        This needs two agents, one at each end. Add another agent first.
      </p>
    )
  }
  return (
    <>
      <Select
        label={call ? 'Call this agent' : 'Target agent'}
        value={value.target}
        onChange={(e) => choose(e.target.value)}
        options={[
          { value: '', label: loading ? 'Loading agents…' : 'Choose an agent' },
          ...agents.map((a) => ({ value: a.id, label: agentOption(a) })),
        ]}
      />
      {value.target && sources.length === 1 && !more ? (
        // The only other agent is chosen already. A box to tick would ask to untick it.
        <p className="text-data">
          {call ? 'The call comes from' : 'The probes come from'}{' '}
          <strong>{agentOption(sources[0])}</strong>, your only other agent.
        </p>
      ) : (
        <fieldset className={styles.agentSources}>
          <legend className={styles.agentSourcesLegend}>{call ? 'Call from' : 'Probe from'}</legend>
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
      )}
      {call ? null : (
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
      )}
      <p className={styles.fieldHint} role={problem ? 'status' : undefined}>
        {problem ||
          (call
            ? 'The agent answers by itself, on UDP port 5004. Nothing has to be set up there, and only your own agents get an answer.'
            : 'Each source pings the target agent and traces the route to it.')}
      </p>
    </>
  )
}

function agentOption(a: Agent): string {
  return a.advertise_address ? `${a.name} (${a.advertise_address})` : `${a.name} (no address yet)`
}
