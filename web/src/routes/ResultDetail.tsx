// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { Link } from 'react-router-dom'
import styles from './results.module.css'
import {
  Badge,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Table,
  type Column,
} from '../components'
import { a, latencyFamily, m, useLatestResults, type LatestResult } from '../api/results'
import { useAuth } from '../auth/useAuth'
import { browserStepCount } from '../lib/clientGuards'
import type { Test } from '../api/tests'
import { DateTime } from '../time/DateTime'
import { useI18n } from '../i18n/useI18n'
import {
  formatCount,
  formatDecimal,
  formatInteger,
  formatPercentValue,
  formatUnit,
} from '../i18n/number'
import { TestHistory } from './TestHistory'
import { pathHref } from './testForm'
import { TestResultTagContext } from './TestResultTagContext'
import { BrowserVitals } from './BrowserVitals'
import { AgentName } from '../components/AgentName'

/** Per-type synthetic result views (S-FE5). One consistent pattern across
 *  types — header kv + a type-specific breakdown — extending the S9 screens
 *  with S8a components only. Every shipped type renders named fields; unknown
 *  types fall back to a named metrics table, never raw JSON. */

function num(v: number | undefined, unit = '', digits = 1, locale = 'en'): string {
  if (v === undefined) return '—'
  const suffix = unit.trim()
  if (suffix === '%') return formatPercentValue(v, locale, { maximumFractionDigits: digits })
  if (suffix) return formatUnit(v, suffix, locale, { maximumFractionDigits: digits })
  return formatDecimal(v, locale, { maximumFractionDigits: digits })
}

/** HTTPWaterfall renders the dns→connect→tls→ttfb phase breakdown (S13). */
function HTTPWaterfall({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  const fmt = (v: number | undefined, unit = '', digits = 1) => num(v, unit, digits, locale)
  const phases: Array<[string, number | undefined]> = [
    ['DNS', m(r, 'http.dns.ms')],
    ['Connect', m(r, 'http.connect.ms')],
    ['TLS', m(r, 'http.tls.ms')],
    ['TTFB', m(r, 'http.ttfb.ms')],
  ]
  const total = m(r, 'http.total.ms') ?? phases.reduce((s, [, v]) => s + (v ?? 0), 0)
  let offset = 0
  return (
    <>
      <ul className={styles.waterfall} aria-label="HTTP timing waterfall">
        {phases.map(([name, v]) => {
          const left = total > 0 ? (offset / total) * 100 : 0
          const width = total > 0 && v !== undefined ? (v / total) * 100 : 0
          offset += v ?? 0
          return (
            <li key={name}>
              <span className={styles.phaseName}>{name}</span>
              <span className={styles.track} aria-hidden="true">
                {v !== undefined ? (
                  <span
                    className={styles.bar}
                    style={{ left: `${left}%`, width: `${Math.max(width, 1)}%` }}
                  />
                ) : null}
              </span>
              <span className={styles.value}>{fmt(v, 'ms')}</span>
            </li>
          )
        })}
      </ul>
      <dl className={styles.kv}>
        <dt>Total</dt>
        <dd>
          {fmt(total, 'ms')}
          {m(r, 'http.status') !== undefined ? ` · HTTP ${fmt(m(r, 'http.status'), '', 0)}` : ''}
        </dd>
        {m(r, 'http.throughput.kbps') !== undefined ? (
          <>
            <dt>Throughput</dt>
            <dd>
              {fmt(m(r, 'http.throughput.kbps'), 'kbps', 0)} ·{' '}
              {fmt(m(r, 'http.content.bytes'), 'bytes', 0)}
            </dd>
          </>
        ) : null}
        {m(r, 'http.tls.cert_expiry_days') !== undefined ? (
          <>
            <dt>Cert expiry</dt>
            <dd>{formatCount(m(r, 'http.tls.cert_expiry_days') ?? 0, 'day', 'days', locale)}</dd>
          </>
        ) : null}
      </dl>
    </>
  )
}

/** DNSBreakdown renders the resolution detail (S12). */
function DNSBreakdown({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  // Current agents namespace DNS attributes; retain reads of historical results.
  const dns = (key: string) => a(r, `probectl.dns.${key}`) ?? a(r, `dns.${key}`)
  const secure = m(r, 'dns.dnssec.secure')
  const answerCount = m(r, 'dns.answers')
  return (
    <dl className={styles.kv}>
      <dt>Query</dt>
      <dd>
        {num(m(r, 'dns.query.ms'), 'ms', 1, locale)} ·{' '}
        {answerCount === undefined ? '—' : formatCount(answerCount, 'answer', 'answers', locale)} ·{' '}
        {dns('rcode') ?? '—'}
      </dd>
      {dns('answer') ? (
        <>
          <dt>Answers</dt>
          <dd>{dns('answer')}</dd>
        </>
      ) : null}
      <dt>Resolver</dt>
      <dd>
        {dns('server') ?? a(r, 'server.address') ?? '—'}
        {dns('transport') ? ` via ${dns('transport')}` : ''}
        {dns('qtype') ? ` · ${dns('qtype')}` : ''}
      </dd>
      {secure !== undefined ? (
        <>
          <dt>DNSSEC</dt>
          <dd>
            <Badge tone={secure === 1 ? 'success' : 'warning'}>
              {secure === 1 ? 'validated' : 'not validated'}
            </Badge>
          </dd>
        </>
      ) : null}
    </dl>
  )
}

/** LatencyLoss renders the shared latency family + loss (S7/S8: icmp/tcp/udp). */
function LatencyLoss({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  const fmt = (v: number | undefined, unit = '', digits = 1) => num(v, unit, digits, locale)
  const fam = latencyFamily(r.type) ?? 'rtt'
  const loss = m(r, 'loss.ratio')
  return (
    <dl className={styles.kv}>
      <dt>Loss</dt>
      <dd>
        {loss !== undefined ? (
          <Badge tone={loss === 0 ? 'success' : loss < 0.05 ? 'warning' : 'danger'}>
            {fmt(loss * 100, '%', 1)}
          </Badge>
        ) : (
          '—'
        )}{' '}
        {fmt(m(r, 'packets.received'), '', 0)}/{fmt(m(r, 'packets.sent'), '', 0)} received
      </dd>
      <dt>{fam === 'rtt' ? 'RTT' : 'Connect'}</dt>
      <dd>
        min {fmt(m(r, `${fam}.min.ms`), 'ms')} · avg {fmt(m(r, `${fam}.avg.ms`), 'ms')} · max{' '}
        {fmt(m(r, `${fam}.max.ms`), 'ms')} · σ {fmt(m(r, `${fam}.stddev.ms`), 'ms')}
      </dd>
      <dt>Jitter</dt>
      <dd>{fmt(m(r, 'jitter.ms'), 'ms')}</dd>
    </dl>
  )
}

/** mosTone maps a MOS onto the standard satisfaction bands. */
function mosTone(mos: number): 'success' | 'warning' | 'danger' {
  if (mos >= 4.0) return 'success'
  if (mos >= 3.6) return 'warning'
  return 'danger'
}

const MOS_WORDS = { success: 'good', warning: 'fair', danger: 'poor' }

/** A call as a person would hear it, then what it was measured from. The model is named, so that a
 * computed score is never mistaken for one that listeners gave. */
function VoiceBreakdown({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  const fmt = (v: number | undefined, unit = '', digits = 1) => num(v, unit, digits, locale)
  const mos = m(r, 'voice.mos')
  const lossRatio = m(r, 'loss.ratio')
  const oneWay = m(r, 'voice.one_way.ms')
  const thereAndBack = m(r, 'rtt.avg.ms')
  const lossPct = m(r, 'voice.loss.pct') ?? (lossRatio === undefined ? undefined : lossRatio * 100)
  return (
    <>
      <dl className={styles.kv}>
        <dt>It would sound</dt>
        <dd>
          {mos !== undefined ? (
            <>
              <Badge tone={mosTone(mos)}>{MOS_WORDS[mosTone(mos)]}</Badge> {fmt(mos, '', 2)} out of
              5 (MOS)
            </>
          ) : (
            '— (nothing came back, so there is nothing to score)'
          )}
        </dd>
        <dt>Packets</dt>
        <dd>
          {fmt(m(r, 'packets.received'), '', 0)} of {fmt(m(r, 'packets.sent'), '', 0)} came back,{' '}
          {fmt(lossPct, '%', 1)} lost
        </dd>
        {mos !== undefined ? (
          <>
            <dt>Jitter</dt>
            <dd>{fmt(m(r, 'voice.jitter.ms'), 'ms')}</dd>
            <dt>Delay</dt>
            <dd>
              {fmt(oneWay, 'ms')} from mouth to ear
              {oneWay !== undefined && thereAndBack !== undefined
                ? `: ${fmt(thereAndBack / 2, 'ms')} on the way and ${fmt(oneWay - thereAndBack / 2, 'ms')} in the phones, which even out the jitter`
                : ''}
              . The packets take {fmt(thereAndBack, 'ms')} there and back.
            </dd>
          </>
        ) : null}
      </dl>
      {mos !== undefined ? (
        <details>
          <summary>How the score is made</summary>
          <dl className={styles.kv}>
            <dt>R-factor</dt>
            <dd>{fmt(m(r, 'voice.r_factor'), '', 1)}</dd>
            <dt>Codec</dt>
            <dd>{a(r, 'voice.codec') ?? '—'}</dd>
            <dt>Model</dt>
            <dd>{a(r, 'voice.model') ?? '—'}</dd>
            <dt>One way</dt>
            <dd>{a(r, 'voice.one_way_estimate') ?? '—'}</dd>
            <dt>Jitter</dt>
            <dd>as RFC 3550 estimates it</dd>
          </dl>
        </details>
      ) : null}
    </>
  )
}

/** What a phone server said, how fast, and who it says it is. */
function SIPBreakdown({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  const status = a(r, 'probectl.sip.status_code')
  // A server says so to every stranger, and it reads like a failure.
  const refuses = r.success && Number(status) >= 400
  const asked = m(r, 'packets.sent') ?? 0
  const expiry = m(r, 'http.tls.cert_expiry_days')
  const transport = a(r, 'probectl.sip.transport')?.toUpperCase()
  return (
    <dl className={styles.kv}>
      <dt>Its answer</dt>
      <dd>
        {status ? (
          <Badge tone={r.success ? 'success' : 'danger'}>
            {`${status} ${a(r, 'probectl.sip.reason') ?? ''}`.trim()}
          </Badge>
        ) : (
          'none'
        )}
        {refuses ? ' It works: a phone server says this to everyone it does not know.' : ''}
      </dd>
      <dt>Answered in</dt>
      <dd>
        {num(m(r, 'rtt.avg.ms'), 'ms', 1, locale)}
        {asked > 1
          ? ` on average, ${formatInteger(m(r, 'packets.received') ?? 0, locale)} of ${formatInteger(asked, locale)} times`
          : ''}
      </dd>
      <dt>Reached at</dt>
      <dd>
        {a(r, 'server.address') ?? '—'}, port {a(r, 'server.port') ?? '—'}
        {transport ? ` over ${transport}` : ''}
      </dd>
      {a(r, 'probectl.sip.server') ? (
        <>
          <dt>Calls itself</dt>
          <dd>{a(r, 'probectl.sip.server')}</dd>
        </>
      ) : null}
      {expiry !== undefined ? (
        <>
          <dt>Certificate</dt>
          <dd>good for {formatCount(expiry, 'more day', 'more days', locale)}</dd>
        </>
      ) : null}
    </dl>
  )
}

interface BrowserStepRow {
  index: number
  name: string
  action: string
  duration?: number
  success?: string
  detail?: string
}

/** BrowserBreakdown renders transaction-level totals plus per-step timings. */
function BrowserBreakdown({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  const fmt = (v: number | undefined, unit = '', digits = 1) => num(v, unit, digits, locale)
  const declared = Number(a(r, 'browser.step_count') ?? m(r, 'transaction.steps') ?? 0)
  const metricStepCount =
    Math.max(
      -1,
      ...Object.keys(r.metrics ?? {})
        .map((key) => /^transaction\.step\.(\d+)\.duration_ms$/.exec(key)?.[1])
        .filter((v): v is string => Boolean(v))
        .map((v) => Number(v)),
    ) + 1
  // WEB-24: browser.step_count is agent-reported; clamp before allocating so a
  // forged count cannot freeze the tab.
  const count = browserStepCount(declared, metricStepCount)
  const rows: BrowserStepRow[] = Array.from({ length: count }, (_, index) => ({
    index,
    name: a(r, `browser.step.${index}.name`) ?? `step ${index + 1}`,
    action: a(r, `browser.step.${index}.action`) ?? '—',
    duration: m(r, `transaction.step.${index}.duration_ms`),
    success: a(r, `browser.step.${index}.success`),
    detail: a(r, `browser.step.${index}.detail`),
  }))
  const columns: Column<BrowserStepRow>[] = [
    { key: 'step', header: 'Step', render: (row) => row.name },
    { key: 'action', header: 'Action', render: (row) => row.action },
    {
      key: 'duration',
      header: 'Duration',
      numeric: true,
      render: (row) => fmt(row.duration, 'ms'),
    },
    {
      key: 'result',
      header: 'Result',
      render: (row) =>
        row.success ? (
          <Badge tone={row.success === 'true' ? 'success' : 'danger'}>
            {row.success === 'true' ? 'ok' : row.detail || 'failed'}
          </Badge>
        ) : (
          (row.detail ?? '—')
        ),
    },
  ]
  return (
    <>
      <dl className={styles.kv}>
        <dt>Transaction</dt>
        <dd>
          {a(r, 'browser.script') ?? 'browser'} · {fmt(m(r, 'transaction.total_ms'), 'ms')}
        </dd>
        <dt>Resources</dt>
        <dd>
          {formatCount(m(r, 'transaction.resources') ?? 0, 'resource', 'resources', locale)} ·{' '}
          {formatCount(
            m(r, 'transaction.failed_steps') ?? 0,
            'failed step',
            'failed steps',
            locale,
          )}
        </dd>
      </dl>
      {a(r, 'browser.screenshot.key') ? (
        <dl className={styles.kv}>
          <dt>Stored failure artifact</dt>
          <dd>
            <code>{a(r, 'browser.screenshot.key')}</code>
          </dd>
          <dt>File type</dt>
          <dd>{a(r, 'browser.screenshot.content_type') ?? 'Not reported'}</dd>
          <dt>Retrieve</dt>
          <dd>
            Ask your storage operator to retrieve this reference from the producing agent’s
            configured object store. This is a storage reference, not a download URL. Inspect
            captured HTML as untrusted text.
          </dd>
        </dl>
      ) : null}
      <Table
        caption="Browser transaction steps"
        columns={columns}
        rows={rows}
        rowKey={(row) => String(row.index)}
      />
    </>
  )
}

/** GenericMetrics is the named-field fallback for types without a dedicated
 *  view — still a labeled table, never raw JSON. */
function GenericMetrics({ r }: { r: LatestResult }) {
  const { locale } = useI18n()
  const rows = Object.entries(r.metrics ?? {}).sort(([x], [y]) => x.localeCompare(y))
  const columns: Column<[string, number]>[] = [
    { key: 'metric', header: 'Metric', render: ([k]) => k },
    {
      key: 'value',
      header: 'Value',
      numeric: true,
      render: ([, v]) => formatDecimal(v, locale, { maximumFractionDigits: 3 }),
    },
  ]
  if (rows.length === 0) return <p>No metrics reported.</p>
  return (
    <Table caption={`Metrics for ${r.type}`} columns={columns} rows={rows} rowKey={([k]) => k} />
  )
}

function TypedBreakdown({ r }: { r: LatestResult }) {
  switch (r.type) {
    case 'http':
      return <HTTPWaterfall r={r} />
    case 'dns':
      return <DNSBreakdown r={r} />
    case 'icmp':
    case 'tcp':
    case 'udp':
      return <LatencyLoss r={r} />
    case 'voice':
      return <VoiceBreakdown r={r} />
    case 'sip':
      return <SIPBreakdown r={r} />
    case 'browser':
      return <BrowserBreakdown r={r} />
    default:
      return <GenericMetrics r={r} />
  }
}

/** What people ask first about a test: since when is it so, and is its time normal? */
function Steady({ test }: { test: Test }) {
  const { locale } = useI18n()
  const { state, since, since_exact, usual_low_ms, usual_high_ms } = test.health ?? {}
  const works = state === 'passing'
  if (!works && state !== 'failing') return null
  const ms = (value: number) => num(value, 'ms', value < 10 ? 1 : 0, locale)
  return (
    <p className="text-data">
      {since ? (
        <>
          {works ? 'It has worked without a break since ' : 'It has failed since '}
          <DateTime value={since} />
          {since_exact ? '. ' : ' at least. '}
        </>
      ) : null}
      {usual_low_ms !== undefined && usual_high_ms !== undefined
        ? `It usually takes ${ms(usual_low_ms)} to ${ms(usual_high_ms)}.`
        : null}
    </p>
  )
}

/** ResultDetail shows a test's latest result per reporting agent. */
export function ResultDetail({ test, onClose }: { test: Test; onClose: () => void }) {
  const { tenant, user } = useAuth()
  const scope = `${tenant.id}:${user.id}`
  const latest = useLatestResults(scope)
  const matches = (latest.isError ? [] : (latest.data?.items ?? [])).filter((r) => {
    const testID = a(r, 'probectl.test.id')
    // The definition names an agent; its results name the address that was pinged or called.
    if (test.type === 'agent') return testID === test.id
    if (r.type !== test.type) return false
    if (r.type === 'browser' && a(r, 'browser.transaction_kind') === 'api') {
      // The agent publishes the origin only, keeping paths and query values private.
      return testID === test.id
    }
    // Keep the existing target match for browser and non-browser results.
    return r.target === test.target && (testID === undefined || testID === test.id)
  })

  return (
    <Modal open onClose={onClose} title={`${test.name} — latest results`}>
      <Steady test={test} />
      <TestHistory test={test} />
      {test.type === 'noop' ? null : (
        <p className="my-3">
          <Link to={pathHref(test)}>See the path that it takes</Link>
        </p>
      )}
      {latest.isPending ? (
        <LoadingState label="Loading latest results…" />
      ) : latest.isError ? (
        <ErrorState description="Could not load the latest results for this test." />
      ) : matches.length === 0 ? (
        <EmptyState
          title="The newest answer is still to come"
          description={
            latest.data && !latest.data.collector_running
              ? 'This server does not collect results.'
              : 'It shows here after the next run, for a new test as after a restart of the server. If nothing comes, check that the test is switched on and that an agent is connected.'
          }
        />
      ) : (
        matches.map((r) => (
          <div
            className={styles.agentBlock}
            key={`${a(r, 'probectl.test.id') ?? 'legacy'}-${r.agent_id}-${r.type}-${r.target}`}
          >
            <dl className={styles.kv}>
              <dt>Agent</dt>
              <dd>
                {r.agent_id ? <AgentName id={r.agent_id} /> : '—'} ·{' '}
                <Badge tone={r.success ? 'success' : 'danger'}>{r.success ? 'ok' : 'failed'}</Badge>{' '}
                · <DateTime value={r.observed_at} />
              </dd>
              {r.error ? (
                <>
                  <dt>Error</dt>
                  <dd>{r.error}</dd>
                </>
              ) : null}
            </dl>
            <TypedBreakdown r={r} />
            {r.type === 'browser' &&
              a(r, 'browser.driver') === 'browser' &&
              a(r, 'probectl.test.id') === test.id && (
                <BrowserVitals latest={r} testID={test.id} scope={scope} />
              )}
          </div>
        ))
      )}
      <TestResultTagContext results={matches} />
    </Modal>
  )
}
