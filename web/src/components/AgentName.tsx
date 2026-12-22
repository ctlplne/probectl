// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useAgentNames } from '../api/agents'

/**
 * An agent as people know it. Hovering tells its ID, which logs and the API use;
 * an agent without a name, or one this person may not read, stays an ID.
 */
export function AgentName({ id }: { id: string }) {
  // api-error-covered: name — the hook answers without names, and the ID stays
  const name = useAgentNames().get(id)
  return name ? <span title={id}>{name}</span> : <code>{id}</code>
}
