// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo } from 'react'
import { useAlertRules } from '../api/alerts'
import type { AuditEvent } from '../api/audit'
import { useAuth } from '../auth/useAuth'
import { useAgentNames } from './agentTests'
import { useAllTests } from './customDashboards/useAllTests'

/** What the IDs in these records are called now, as far as the reader may see it: tests, agents, alert
 * rules, and the people who signed in. The records themselves hold IDs, which never change. */
export function useAuditNames(events: readonly AuditEvent[]): ReadonlyMap<string, string> {
  const { permissions } = useAuth()
  // api-error-covered: tests — an ID then stays an ID
  const tests = useAllTests(permissions.includes('test.read'))
  const agents = useAgentNames(permissions.includes('agent.read'))
  // api-error-covered: rules — an ID then stays an ID
  const rules = useAlertRules(permissions.includes('alert.read'))
  return useMemo(() => {
    const names = new Map(agents)
    for (const { id, name } of [...(tests.data ?? []), ...(rules.data ?? [])]) names.set(id, name)
    for (const { action, actor, target } of events)
      if (action === 'auth.login' && target) names.set(target, actor)
    return names
  }, [agents, tests.data, rules.data, events])
}
