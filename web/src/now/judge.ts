// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { ActiveAlert } from '../api/alerts'
import type { Incident } from '../api/incidents'
import type { Test } from '../api/tests'

/** Something that is not well, in one line. */
export interface NowLine {
  key: string
  kind: 'incident' | 'test' | 'alert'
  tone: 'danger' | 'warning'
  text: string
  href: string
  since?: string
  /** Who is on it. */
  by?: string
}

export interface Now {
  /** unknown: what would tell cannot be read. empty: nothing was ever measured. */
  state: 'well' | 'poor' | 'trouble' | 'unknown' | 'empty'
  lines: NowLine[]
  /** Tests that work, of those that are switched on. */
  working: number
  /** Incidents that ended within the last day. */
  ended: number
}

export interface NowInput {
  tests?: readonly Test[]
  incidents?: readonly Incident[]
  alerts?: readonly ActiveAlert[]
  /** Somebody judges the alert rules at this moment. */
  judging?: boolean
  now: number
}

const DAY = 86_400_000

function troubleOf(test: Test): NowLine | undefined {
  const { health } = test
  if (!test.enabled || !health) return undefined
  const line = {
    key: `test:${test.id}`,
    kind: 'test' as const,
    href: `/targets?test_id=${test.id}`,
  }
  switch (health.state) {
    case 'failing':
      return {
        ...line,
        tone: 'danger',
        text: `${test.name}: ${health.problem || health.last_error || 'it fails'}`,
        since: health.since,
      }
    case 'degraded':
      return { ...line, tone: 'warning', text: `${test.name}: ${health.problem ?? 'it is poor'}` }
    case 'no_data':
      // It ran before, and nobody knows how it is now. A new test is no trouble.
      return health.last_run_at
        ? {
            ...line,
            tone: 'warning',
            text: `${test.name}: no new results`,
            since: health.last_run_at,
          }
        : undefined
    default:
      return undefined
  }
}

/** Is all well? What is wrong comes first, and each thing is told once: an alert about a test or an
 * incident that is on the list already adds nothing. */
export function judgeNow({ tests, incidents, alerts, judging, now }: NowInput): Now {
  const open = (incidents ?? []).filter(
    (one) => one.status === 'open' && one.severity !== 'info' && !one.recovered_at,
  )
  const lines: NowLine[] = open.map((one) => ({
    key: `incident:${one.id}`,
    kind: 'incident',
    tone: one.severity === 'critical' ? 'danger' : 'warning',
    text: one.title || one.target || one.id,
    href: `/incidents?incident=${one.id}`,
    since: one.started_at,
    by: one.taken?.by,
  }))
  const troubled = (tests ?? []).map(troubleOf).filter((line) => line !== undefined)
  lines.push(...troubled)
  const told = new Set([...open.map((one) => one.id), ...troubled.map((line) => line.key.slice(5))])
  for (const alert of alerts ?? []) {
    if (alert.silenced_until || alert.severity === 'info') continue
    if (told.has(alert.incident_id ?? '') || told.has(alert.labels?.test_id ?? '')) continue
    lines.push({
      key: `alert:${alert.fingerprint}`,
      kind: 'alert',
      tone: alert.severity === 'critical' ? 'danger' : 'warning',
      text: alert.sentence || alert.rule_name,
      href: '/alerts',
      since: alert.since,
      by: alert.acked_by,
    })
  }
  lines.sort((a, b) => Number(b.tone === 'danger') - Number(a.tone === 'danger'))

  const on = (tests ?? []).filter((test) => test.enabled)
  const measured = on.filter((test) => (test.health?.agents_reporting ?? 0) > 0)
  const known = tests && incidents && alerts && judging
  const state = lines.some((line) => line.tone === 'danger')
    ? 'trouble'
    : lines.length > 0
      ? 'poor'
      : !known
        ? 'unknown'
        : measured.length === 0
          ? 'empty'
          : 'well'
  return {
    state,
    lines,
    working: on.filter((test) => test.health?.state === 'passing').length,
    ended: (incidents ?? []).filter(
      (one) =>
        one.status === 'resolved' &&
        one.severity !== 'info' &&
        now - Date.parse(one.resolved_at ?? one.last_seen_at) < DAY,
    ).length,
  }
}
