// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import styles from './PathSnapshot.module.css'
import type { HopNode, PathOverlayItem } from '../api/paths'
import { useI18n } from '../i18n/useI18n'
import { analyzeOverlay, eachWay, tracerouteText } from './pathOverlay'
import { PathOverlayGraph } from './PathOverlayGraph'
import { PathLegend, WhereItBreaks } from './PathFindings'
import {
  LABEL_MIN_COLUMN,
  measureFormat,
  networkSlots,
  overlayLayout,
  vantageLabelsOf,
} from './pathOverlayModel'
import { ownedOnGraph, type OwnedInterface } from './ownedInterfaces'
import { geoConflicts } from './geoLatency'
import { dscpOf, dscpWords, quoteFindings, quoteNotes } from './pathQuotes'
import { utcTime } from './pathSnapshotFile'
import type { PathGraphOptions } from './pathViewOptions'

/** The width the snapshot's graph is laid out to: it reads on a screen and
 * fits a landscape page. */
const SNAPSHOT_WIDTH = 1040

export interface PathSnapshotDocumentProps {
  /** Every vantage's round, for the network colours. */
  items: readonly PathOverlayItem[]
  /** The rounds on the graph. */
  shown: readonly PathOverlayItem[]
  options: PathGraphOptions
  /** What the snapshot is a path to, as its title names it. */
  target: string
  /** The test's name; left out of a snapshot for outside the organisation. */
  testName?: string
  /** The tenant's own interfaces; left out of a snapshot for outside. */
  owned?: ReadonlyMap<string, OwnedInterface>
  /** Private addresses and internal names are hidden. */
  hidden: boolean
  madeAt: Date
}

/** What the reader saw on the Path view, as a document: no control in it. */
export function PathSnapshotDocument({
  items,
  shown,
  options,
  target,
  testName,
  owned,
  hidden,
  madeAt,
}: PathSnapshotDocumentProps) {
  const vantageLabels = vantageLabelsOf(items)
  const times = shown
    .map((i) => i.observed_at)
    .filter(Boolean)
    .sort()
  const label = (item: PathOverlayItem) => vantageLabels.get(item.vantage) ?? item.vantage
  return (
    <div className={styles.page}>
      <article className={styles.document} data-path-snapshot>
        <header className={styles.header}>
          <p className={styles.kicker}>probectl path snapshot</p>
          <h1 className={styles.title}>Path to {target}</h1>
          <dl className={styles.facts}>
            {testName ? (
              <>
                <dt>Test</dt>
                <dd>{testName}</dd>
              </>
            ) : null}
            <dt>Traced from</dt>
            <dd>{shown.map(label).join(', ')}</dd>
            <dt>{times.length > 1 && times[0] !== times[times.length - 1] ? 'Rounds' : 'Round'}</dt>
            <dd>
              {times.length === 0
                ? '—'
                : times[0] === times[times.length - 1]
                  ? utcTime(times[0])
                  : `${utcTime(times[0])} to ${utcTime(times[times.length - 1])}`}
            </dd>
            <dt>Made</dt>
            <dd>{utcTime(madeAt)}</dd>
          </dl>
          {hidden ? (
            <p className={styles.note}>
              Private addresses are shown as private-1, private-2 and so on, and agent, device and
              test names are left out.
            </p>
          ) : null}
        </header>
        <PathPicture items={items} shown={shown} options={options} target={target} owned={owned} />
        <section className={styles.section} aria-label="Hops">
          <h2 className={styles.heading}>Hops</h2>
          {shown.map((item) => (
            <HopTable key={item.vantage} item={item} label={label(item)} />
          ))}
        </section>
        <section className={styles.section} aria-label="Traceroute text">
          <h2 className={styles.heading}>Traceroute text</h2>
          <pre className={styles.text}>{shown.map(tracerouteText).join('\n\n')}</pre>
        </section>
        <footer className={styles.footer}>
          Made with probectl from the Path view. A read-only copy: it changes nothing, and opening
          it fetches nothing. Times are UTC.
        </footer>
      </article>
    </div>
  )
}

/** The graph of some rounds, where the way breaks, and what the marks mean. */
export function PathPicture({
  items,
  shown,
  options,
  target,
  owned,
}: Pick<PathSnapshotDocumentProps, 'items' | 'shown' | 'options' | 'target' | 'owned'>) {
  const thresholds = { lossRatio: options.lossPct / 100, delayMs: options.delayMs }
  const vantageLabels = vantageLabelsOf(items)
  const networks = networkSlots(items, options.metric)
  const { graph, size, colW } = overlayLayout(
    shown,
    { ...options, zoom: 0 },
    new Set(options.open),
    SNAPSHOT_WIDTH,
  )
  const findings = analyzeOverlay(graph, thresholds)
  const conflicts = geoConflicts(shown)
  const quotes = quoteFindings(shown)
  const { edgeNotes, nodeNotes } = quoteNotes(graph, quotes)
  const mine = ownedOnGraph(graph, owned)
  return (
    <>
      <section className={styles.section} aria-label="Graph">
        <h2 className={styles.heading}>Graph</h2>
        <div className={styles.graph}>
          <PathOverlayGraph
            target={target}
            graph={graph}
            size={size}
            slots={new Map(networks.map((n) => [n.key, n.slot]))}
            thresholds={thresholds}
            metric={options.metric}
            showLabels={colW >= LABEL_MIN_COLUMN}
            colW={colW}
            selection={null}
            onSelect={() => undefined}
            onExpand={() => undefined}
            matches={null}
            vantageLabels={vantageLabels}
            owned={owned}
            geoDoubts={new Set(conflicts.map((c) => c.far.ip))}
            edgeNotes={edgeNotes}
            nodeNotes={nodeNotes}
          />
        </div>
      </section>
      <div className={styles.columns}>
        <WhereItBreaks
          model={{
            findings,
            byID: new Map(graph.nodes.map((n) => [n.id, n])),
            conflicts,
            quotes,
            mine,
            ways: eachWay(items),
            items,
            shown,
            vantageLabels,
          }}
          lossPct={options.lossPct}
          delayMs={options.delayMs}
          formatTime={utcTime}
        />
        <PathLegend
          networks={networks}
          findings={findings}
          quotes={quotes}
          mine={mine}
          routeChanges={false}
          lossPct={options.lossPct}
          delayMs={options.delayMs}
        />
      </div>
    </>
  )
}

/** One vantage's hops, every probe count and delay as measured; a silent
 * hop is a row of its own. */
export function HopTable({ item, label }: { item: PathOverlayItem; label: string }) {
  const { locale } = useI18n()
  const { ms, pct } = measureFormat(locale)
  const byTTL = new Map(item.path.hops.map((h) => [h.ttl, h.nodes]))
  const last = item.path.hops.reduce((m, h) => Math.max(m, h.ttl), 0)
  const nodes = item.path.hops.flatMap((h) => h.nodes)
  const quoted = nodes.some((n) => n.quoted_tos !== undefined || !!n.quoted_source)
  const mpls = nodes.some((n) => (n.mpls?.length ?? 0) > 0)
  const rows: { ttl: number; node?: HopNode; first: boolean }[] = []
  for (let ttl = 1; ttl <= last; ttl++) {
    const answered = byTTL.get(ttl) ?? []
    if (answered.length === 0) rows.push({ ttl, first: true })
    answered.forEach((node, i) => rows.push({ ttl, node, first: i === 0 }))
  }
  const dash = '—'
  return (
    <table className={styles.hops}>
      <caption>
        {label} · {utcTime(item.observed_at)} ·{' '}
        {item.path.destination_reached ? 'reached the target' : 'stopped before the target'}
      </caption>
      <thead>
        <tr>
          <th scope="col">Hop</th>
          <th scope="col">Address</th>
          <th scope="col">Name</th>
          <th scope="col">Network</th>
          <th scope="col">Answered</th>
          <th scope="col">Loss</th>
          <th scope="col">Forwarding loss</th>
          <th scope="col">Min / avg / max</th>
          {quoted ? <th scope="col">DSCP received</th> : null}
          {quoted ? <th scope="col">Source received</th> : null}
          {mpls ? <th scope="col">MPLS labels</th> : null}
        </tr>
      </thead>
      <tbody>
        {rows.map(({ ttl, node, first }) =>
          node ? (
            <tr key={`${ttl}:${node.ip}`}>
              <td>{first ? ttl : ''}</td>
              <td className={styles.mono}>{node.ip}</td>
              <td className={styles.mono}>{node.hostname ?? ''}</td>
              <td>
                {node.network?.asn
                  ? `AS${node.network.asn}${node.network.name ? ` ${node.network.name}` : ''}`
                  : dash}
              </td>
              <td>
                {node.received} of {node.sent}
              </td>
              <td>{pct(node.loss_ratio)}</td>
              <td>
                {node.forwarding_loss_ratio === undefined ? dash : pct(node.forwarding_loss_ratio)}
              </td>
              <td>
                {node.received > 0
                  ? `${ms(node.rtt_min_ms)} / ${ms(node.rtt_avg_ms)} / ${ms(node.rtt_max_ms)}`
                  : dash}
              </td>
              {quoted ? (
                <td>{node.quoted_tos === undefined ? dash : dscpWords(dscpOf(node.quoted_tos))}</td>
              ) : null}
              {quoted ? <td className={styles.mono}>{node.quoted_source ?? dash}</td> : null}
              {mpls ? (
                <td className={styles.mono}>{node.mpls?.map((l) => l.label).join(' ')}</td>
              ) : null}
            </tr>
          ) : (
            <tr key={`${ttl}:silent`}>
              <td>{ttl}</td>
              <td colSpan={7 + (quoted ? 2 : 0) + (mpls ? 1 : 0)}>no answer</td>
            </tr>
          ),
        )}
      </tbody>
    </table>
  )
}
