// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useFlowTop } from '../api/planes'
import { useAuth } from '../auth/useAuth'
import { formatScaledBitRate } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'

/**
 * The headline of a prediction that names nothing. The graph knows only what probectl watched, while
 * a router tells by its own flow records that traffic goes through it, whoever that belongs to.
 */
export function TopologyNothingKnown({ target, live }: { target: string; live: boolean }) {
  const { permissions } = useAuth()
  const { locale } = useI18n()
  const device = target.startsWith('device:') ? target.slice('device:'.length) : ''
  // api-error-covered: traffic — without it the sentence claims no more than what the graph shows
  const traffic = useFlowTop(
    'exporter',
    '1h',
    1,
    [{ field: 'exporter', value: device }],
    undefined,
    live && device !== '' && permissions.includes('flow.read'),
  )
  const sent = traffic.data?.items.find((row) => row.key === device)
  const measured = traffic.data?.measured_seconds ?? 3600
  if (!sent || sent.bytes === 0 || measured <= 0)
    return (
      <p>
        <strong>Nothing that probectl has seen goes through it:</strong> no path, test, service or
        prefix.
      </p>
    )
  return (
    <p>
      <strong>Traffic goes through it,</strong> about{' '}
      {formatScaledBitRate((sent.bytes * 8) / measured, locale)} by its own flow records. No path,
      test, service or prefix that probectl has seen does, so it cannot say what would break.
    </p>
  )
}
