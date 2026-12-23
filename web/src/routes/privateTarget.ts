// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { Agent } from '../api/agents'
import type { Test } from '../api/tests'
import { callsAgent, nameServersOf, type TestDraft } from './testForm'

/** The parameter with which a test may ask private addresses. */
export const PRIVATE_PARAM = 'allow_private_targets'

// What an agent says when it stopped a test at such an address (internal/canary/ssrf.go), as
// agents say it now and as they did before v0.7.11.
const REFUSALS = [
  /(\S+) is .+, and this test may not ask those/,
  /target (\S+) is denied by the SSRF guard/,
]

/**
 * The address that a test may not ask yet although an administrator can allow it, "" when the
 * agents did not say which, and undefined when nothing of the kind is wrong.
 */
export function privateAddressOf(test: Test): string | undefined {
  if (test.params?.[PRIVATE_PARAM] === 'true') return undefined
  if (test.run_check?.reason === 'private_target') return ''
  for (const refusal of REFUSALS) {
    const found = refusal.exec(
      test.health?.state === 'failing' ? (test.health.last_error ?? '') : '',
    )
    if (found) return found[1]
  }
  return undefined
}

/** Whether agents refuse a test with this exception as well, because of how they were set up. */
export const agentsStayOutside = (test: Test): boolean =>
  test.run_check?.reason === 'private_target' && test.params?.[PRIVATE_PARAM] === 'true'

// Names that only a network's own name server knows.
const INSIDE =
  /(^[^.]+|\.(localhost|local|lan|internal|intranet|corp|home|home\.arpa|private|test))$/

const inside4 = ([a, b]: number[]) =>
  a === 0 ||
  a === 10 ||
  a === 127 ||
  (a === 100 && b >= 64 && b < 128) ||
  (a === 169 && b === 254) ||
  (a === 172 && b >= 16 && b < 32) ||
  (a === 192 && b === 168) ||
  (a === 198 && (b === 18 || b === 19))

/** The host of a target: a web address, an address with a port, or the host itself. */
function hostOf(target: string): string {
  const typed = target.trim()
  if (/\s/.test(typed)) return '' // no address; the server says what is wrong with it
  try {
    if (typed.includes('://')) return new URL(typed).hostname.replace(/^\[|\]$/g, '')
  } catch {
    return ''
  }
  const bracketed = /^\[(.+)\](:\d+)?$/.exec(typed)
  if (bracketed) return bracketed[1]
  // More than one colon is an IPv6 address, not a port.
  return typed.split(':').length === 2 ? typed.split(':')[0] : typed
}

/**
 * Whether a target looks like an address inside a network. A name that looks public can still
 * lead inside: the agents find that out, and the console then offers to allow it.
 */
export function looksPrivate(target: string): boolean {
  const host = hostOf(target).toLowerCase().replace(/\.$/, '')
  if (host === '') return false
  if (host.includes(':')) return host === '::1' || /^(f[cd]|fe[89ab])/.test(host)
  const parts = host.split('.')
  if (parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part)))
    return inside4(parts.map(Number))
  return INSIDE.test(host)
}

/** The first thing that a new test would ask inside a network, as its reader knows it. */
export function insideOf(draft: TestDraft, agents: Agent[]): string | undefined {
  if (draft.kind === 'noop') return undefined
  if (draft.kind === 'agent' || callsAgent(draft)) {
    const { target, sources, direction } = draft.agents
    const asked = draft.kind === 'agent' && direction === 'both' ? [target, ...sources] : [target]
    const one = agents.find(
      (agent) => asked.includes(agent.id) && looksPrivate(agent.advertise_address ?? ''),
    )
    return one && `${one.name} (${one.advertise_address})`
  }
  // A DNS test asks its name servers; the name it looks up is not asked.
  const asked =
    draft.kind === 'dns' ? nameServersOf(draft) : [draft.recording?.startURL ?? draft.target.trim()]
  return asked.find(looksPrivate)
}
