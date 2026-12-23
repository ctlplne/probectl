// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { Test } from '../api/tests'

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
