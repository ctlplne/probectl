// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Link } from 'react-router-dom'
import { Button, Sparkline, StatusDot } from '../components'
import type { Test } from '../api/tests'
import { useTime } from '../time/useTime'
import { useI18n } from '../i18n/useI18n'
import { relativeAge } from '../time/relative'
import { agentsStayOutside, privateAddressOf } from './privateTarget'
import styles from './TestHealthCells.module.css'

/** A test stopped at an address inside a network: what happened, and the way to allow it. */
function PrivateAddress({ address, onAllow }: { address: string; onAllow?: () => void }) {
  return (
    <>
      <small className={styles.reason}>
        {address ? `${address} is` : 'The target is'} inside a private network, and this test may
        not ask those yet.
      </small>
      {onAllow ? (
        <Button size="sm" variant="secondary" onClick={onAllow}>
          Allow it
        </Button>
      ) : null}
    </>
  )
}

/** The test may go inside a network, but its agents were set up not to. */
function AgentsStayOutside() {
  const { t } = useI18n()
  return <small className={styles.reason}>{t('targets.inside.agents')}</small>
}

/** The status an operator should believe: disabled, won't run, failing, passing or no data. */
export function TestStatus({
  test,
  onAllowPrivate,
}: {
  test: Test
  /** For somebody who may let a test ask private addresses. */
  onAllowPrivate?: () => void
}) {
  if (!test.enabled) return <StatusDot tone="neutral" label="Disabled" />
  const privateAddress = privateAddressOf(test)
  const check = test.run_check?.state === 'ok' ? undefined : test.run_check
  const reason = check?.reason?.replace(/_/g, ' ')
  const health = test.health
  // Agents that refuse a test say nothing about the agents that run it.
  const running = check?.state !== 'will_not_run' && (health?.agents_reporting ?? 0) > 0
  if (check && !running) {
    return (
      <span className={styles.status} title={check.detail}>
        <StatusDot
          tone="warning"
          label={
            check.state === 'will_not_run'
              ? "Won't run"
              : check.reason === 'needs_browser'
                ? 'Waits for a browser'
                : 'Refused by agents'
          }
        />
        {check.reason === 'needs_browser' ? (
          <Link className={styles.reason} to="/admin?section=fleet&add_agent=browser">
            Add an agent with a browser
          </Link>
        ) : privateAddress !== undefined ? (
          <PrivateAddress address={privateAddress} onAllow={onAllowPrivate} />
        ) : agentsStayOutside(test) ? (
          <AgentsStayOutside />
        ) : (
          <small className={styles.reason}>{reason}</small>
        )}
      </span>
    )
  }
  const refusing = check?.refusing_agents?.length ?? 0
  // Of a page test it is expected that only the agents with a browser run it.
  const note =
    check && check.reason !== 'needs_browser' ? (
      <small className={styles.reason} title={check.detail}>
        {`Not run by ${refusing} ${refusing === 1 ? 'agent' : 'agents'}: ${reason}`}
      </small>
    ) : null
  switch (health?.state) {
    case 'failing':
      return (
        <span className={styles.status} title={health.last_error}>
          <StatusDot
            tone="danger"
            label={
              health.agents_reporting > 1
                ? `Failing on ${health.agents_failing} of ${health.agents_reporting}`
                : 'Failing'
            }
          />
          {privateAddress !== undefined ? (
            <PrivateAddress address={privateAddress} onAllow={onAllowPrivate} />
          ) : (
            <small className={styles.reason}>{health.problem ?? health.last_error}</small>
          )}
          {note}
        </span>
      )
    case 'degraded':
      return (
        <span className={styles.status}>
          <StatusDot
            tone="warning"
            label={
              health.agents_reporting > 1
                ? `Poor on ${health.agents_degraded} of ${health.agents_reporting}`
                : 'Poor'
            }
          />
          <small className={styles.reason}>{health.problem}</small>
          {note}
        </span>
      )
    case 'passing':
      return (
        <span className={styles.status}>
          <StatusDot tone="success" label="Passing" />
          {note}
        </span>
      )
    default:
      return health?.last_run_at ? (
        <Silent since={health.last_run_at} />
      ) : (
        <StatusDot tone="neutral" label="No results yet" />
      )
  }
}

export function TestLastRun({ test }: { test: Test }) {
  const time = useTime()
  const { locale } = useI18n()
  const at = test.health?.last_run_at
  if (!at) return <span className={styles.muted}>—</span>
  return (
    <time dateTime={at} title={time.format(at).text} className={styles.value}>
      {relativeAge(at, Date.now(), locale)}
    </time>
  )
}

/** Nobody knows how a test is that ran before and sends nothing now. */
function Silent({ since }: { since: string }) {
  const { locale, t } = useI18n()
  return (
    <span className={styles.status}>
      <StatusDot tone="warning" label={t('targets.silent')} />
      <small className={styles.reason}>
        {t('targets.silent.since', { age: relativeAge(since, Date.now(), locale) })}
      </small>
    </span>
  )
}

function formatMs(ms: number): string {
  return ms >= 100 ? `${Math.round(ms)} ms` : `${ms.toFixed(1)} ms`
}

/** Latency of the latest passing runs, with the recent trend beside it. */
export function TestLatency({ test }: { test: Test }) {
  const health = test.health
  const series = (health?.recent ?? [])
    .filter((p) => p.success && typeof p.duration_ms === 'number')
    .map((p) => p.duration_ms as number)
  if (typeof health?.latency_ms !== 'number') return <span className={styles.muted}>—</span>
  return (
    <span className={styles.trend}>
      <span className={styles.value}>{formatMs(health.latency_ms)}</span>
      {series.length > 1 ? (
        <span className={styles.spark}>
          <Sparkline data={series} label={`${test.name} latency, last ${series.length} runs`} />
        </span>
      ) : null}
    </span>
  )
}

export function TestLoss({ test }: { test: Test }) {
  const loss = test.health?.loss_ratio
  if (typeof loss !== 'number') return <span className={styles.muted}>—</span>
  return (
    <span className={styles.value}>{(loss * 100).toFixed(loss > 0 && loss < 0.01 ? 2 : 0)}%</span>
  )
}
