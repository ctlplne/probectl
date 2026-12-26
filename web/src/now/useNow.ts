// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useActiveAlerts } from '../api/alerts'
import { useIncidents } from '../api/incidents'
import { useAuth } from '../auth/useAuth'
import { useAllTests } from '../routes/customDashboards/useAllTests'
import { judgeNow, type Now } from './judge'

const RIGHTS = ['test.read', 'incident.read', 'alert.read']

/** Whether all is well, from what the tests, the incidents and the alerts say at this moment. Who may
 * not read all three gets no verdict, because half of the truth would be a wrong one. */
export function useNow(): { allowed: boolean; loading: boolean; now?: Now } {
  const { permissions } = useAuth()
  const allowed = RIGHTS.every((right) => permissions.includes(right))
  // api-error-covered: tests, incidents, alerts — the verdict says that nobody can tell
  const tests = useAllTests(allowed, 30_000)
  const incidents = useIncidents(allowed)
  const alerts = useActiveAlerts(allowed)
  if (!allowed) return { allowed, loading: false }
  if (tests.isLoading || incidents.isLoading || alerts.isLoading) return { allowed, loading: true }
  return {
    allowed,
    loading: false,
    now: judgeNow({
      tests: tests.isError ? undefined : tests.data,
      incidents: incidents.isError ? undefined : incidents.data,
      alerts: alerts.isError ? undefined : alerts.data?.items,
      judging: alerts.data?.evaluator_running,
      now: Date.now(),
    }),
  }
}
