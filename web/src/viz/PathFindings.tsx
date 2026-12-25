// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// "Where it breaks" and the legend, as the path view and its downloaded
// snapshot both show them.

import type { ReactNode } from 'react'
import styles from './PathOverlay.module.css'
import type { PathOverlayItem } from '../api/paths'
import { DateTime } from '../time/DateTime'
import { useI18n } from '../i18n/useI18n'
import {
  eachWay,
  lossOf,
  networkName,
  type OverlayFindings,
  type OverlayNetwork,
  type OverlayNode,
  type WayRoute,
} from './pathOverlay'
import { directionLabel, measureFormat, nodeName } from './pathOverlayModel'
import { NEAR_CAPACITY_PCT, deviceName, type OwnedInterface } from './ownedInterfaces'
import type { GeoConflict } from './geoLatency'
import { dscpWords, mtuLimitWords, mtuResultWords, type QuoteFindings } from './pathQuotes'

/** Everything the findings say, worked out from the rounds on the graph. */
export interface FindingsModel {
  findings: OverlayFindings
  byID: ReadonlyMap<string, OverlayNode>
  conflicts: readonly GeoConflict[]
  quotes: QuoteFindings
  mine: readonly OwnedInterface[]
  ways: ReturnType<typeof eachWay>
  items: readonly PathOverlayItem[]
  shown: readonly PathOverlayItem[]
  vantageLabels: ReadonlyMap<string, string>
}

export function WhereItBreaks({
  model,
  lossPct,
  delayMs,
  formatTime,
}: {
  model: FindingsModel
  lossPct: number
  delayMs: number
  /** How a round's time is written; the page's own time display by default. */
  formatTime?: (iso: string) => ReactNode
}) {
  const { locale } = useI18n()
  const { ms, pct, km } = measureFormat(locale)
  const { findings, byID, conflicts, quotes, mine, ways, items, shown, vantageLabels } = model
  const named = (vantage: string) => vantageLabels.get(vantage) ?? vantage
  return (
    <section className={styles.detailsSection} aria-label="Where it breaks">
      <h3 className={styles.detailsHeading}>Where it breaks</h3>
      {findings.lossOrigin ? (
        <p className={styles.detailsText}>
          Loss starts at <strong>{nodeName(findings.lossOrigin)}</strong>
          {findings.lossOrigin.network
            ? ` (${networkName(findings.lossOrigin.network)})`
            : ''}: {pct(lossOf(findings.lossOrigin).ratio)} of probes lost there
          {lossOf(findings.lossOrigin).kind === 'forwarding' ? ' and after it' : ''}.
        </p>
      ) : (
        <p className={styles.detailsText}>
          No hop loses {lossPct}% or more on the way to the target.
        </p>
      )}
      {findings.biggestJump ? (
        <p className={styles.detailsText}>
          The biggest delay step is <strong>+{ms(findings.biggestJump.delayMs ?? 0)}</strong>{' '}
          between {nodeName(byID.get(findings.biggestJump.from))} and{' '}
          {nodeName(byID.get(findings.biggestJump.to))}.
        </p>
      ) : (
        <p className={styles.detailsText}>No link adds {delayMs} ms or more.</p>
      )}
      {findings.unreached.length > 0 ? (
        <p className={styles.detailsText}>
          Stopped before the target: {findings.unreached.map(named).join(', ')}.
        </p>
      ) : null}
      {findings.loops.map((node) =>
        (node.loops ?? []).map((loop) => (
          <p key={`${node.id}:${loop.vantage}`} className={styles.detailsText}>
            Routing loop: the route from {named(loop.vantage)} comes back to{' '}
            <strong>{nodeName(node)}</strong> at hops {loop.ttls.join(', ')}.
          </p>
        )),
      )}
      {conflicts.map((c) => (
        <p key={`geo:${c.far.ip}`} className={styles.detailsText}>
          Location check: {c.far.ip} is placed in {c.far.place}, {km(c.distanceKm)} from {c.near.ip}{' '}
          in {c.near.place}, yet answered in {ms(c.far.rttMs)}. Light in fibre needs at least{' '}
          {ms(c.minimumMs)} for that round trip, so one of the two locations is wrong (an anycast
          address often is).
        </p>
      ))}
      {quotes.remarks.map((r) => (
        <p key={`dscp:${r.vantage}`} className={styles.detailsText}>
          DSCP re-marked: the probes from {named(r.vantage)} left as {dscpWords(r.sent)}
          {r.from ? `; ${r.from} still received ${dscpWords(r.sent)}, and` : ', and'} {r.at}{' '}
          received {dscpWords(r.seen)}.
        </p>
      ))}
      {quotes.translations.map((t) => (
        <p key={`nat:${t.vantage}`} className={styles.detailsText}>
          NAT: {t.from ? `between ${t.from} and ${t.at}` : `before ${t.at}`}, the probes from{' '}
          {named(t.vantage)} were translated from {t.original} to {t.translated}.
        </p>
      ))}
      {quotes.limits.map((l) => (
        <p key={`mtu:${l.vantage}:${l.router}`} className={styles.detailsText}>
          {mtuLimitWords(l, named(l.vantage))}
        </p>
      ))}
      {quotes.results.map((m) => {
        const words = mtuResultWords(m, named(m.vantage))
        return words ? (
          <p key={`pmtu:${m.vantage}`} className={styles.detailsText}>
            {words}
          </p>
        ) : null
      })}
      {findings.tunnels.map((edge) => (
        <p key={edge.id} className={styles.detailsText}>
          Inferred MPLS tunnel between {nodeName(byID.get(edge.from))} and{' '}
          {nodeName(byID.get(edge.to))}: routers inside it do not show up in a traceroute.
        </p>
      ))}
      {mine
        .filter((o) => o.state === 'problem')
        .map((o) => (
          <p key={o.ip} className={styles.detailsText}>
            Your device <span className={o.name ? undefined : styles.mono}>{deviceName(o)}</span> at{' '}
            <span className={styles.mono}>{o.ip}</span>: {o.summary.toLowerCase()}.
          </p>
        ))}
      {ways ? <EachWay ways={ways} items={items} /> : null}
      <h3 className={styles.detailsHeading}>Vantages</h3>
      <table className={styles.vantageTable}>
        <thead>
          <tr>
            <th scope="col">From</th>
            <th scope="col">Round</th>
            <th scope="col">Target</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((i) => (
            <tr key={i.vantage}>
              <td>{vantageLabels.get(i.vantage)}</td>
              <td>{formatTime ? formatTime(i.observed_at) : <DateTime value={i.observed_at} />}</td>
              <td>{i.path.destination_reached ? 'reached' : 'not reached'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

function EachWay({
  ways,
  items,
}: {
  ways: NonNullable<ReturnType<typeof eachWay>>
  items: readonly PathOverlayItem[]
}) {
  const out = items.find((i) => i.direction === 'forward')
  const back = items.find((i) => i.direction === 'reverse')
  const line = (item: PathOverlayItem | undefined, way: WayRoute) => (
    <p className={styles.detailsText}>
      <strong>{item ? directionLabel(item) : ''}</strong>: {way.hops}{' '}
      {way.hops === 1 ? 'hop' : 'hops'}
      {way.networks.length > 0 ? `, through ${way.networks.map((n) => n.name).join(', ')}` : ''}
      {way.reached ? '' : ', stopped before the agent'}.
    </p>
  )
  return (
    <section aria-label="Each way" data-path-each-way>
      <h3 className={styles.detailsHeading}>Each way</h3>
      {line(out, ways.forward)}
      {line(back, ways.reverse)}
      {ways.symmetric === undefined ? null : (
        <p className={styles.detailsText}>
          {ways.symmetric
            ? 'The route back crosses the same networks in reverse.'
            : 'The route back crosses different networks: routing differs each way.'}
        </p>
      )}
    </section>
  )
}

/** The graph's legend: its network colours and every mark it uses. */
export function PathLegend({
  networks,
  findings,
  quotes,
  mine,
  routeChanges,
  lossPct,
  delayMs,
}: {
  networks: readonly OverlayNetwork[]
  findings: OverlayFindings
  quotes: QuoteFindings
  mine: readonly OwnedInterface[]
  /** Whether the time strip marks rounds whose route changed. */
  routeChanges: boolean
  lossPct: number
  delayMs: number
}) {
  return (
    <ul className={styles.legend} aria-label="Legend">
      {networks
        .filter((n) => n.slot > 0)
        .map((n) => (
          <li key={n.key} className={styles.legendItem}>
            <span
              className={`${styles.swatch} ${styles[`swatchSlot${n.slot}`]}`}
              aria-hidden="true"
            />
            {n.name}
          </li>
        ))}
      {networks.some((n) => n.slot === 0) ? (
        <li className={styles.legendItem}>
          <span className={`${styles.swatch} ${styles.swatchSlot0}`} aria-hidden="true" />
          Other networks
        </li>
      ) : null}
      <li className={styles.legendItem}>
        <span className={`${styles.swatch} ${styles.swatchNone}`} aria-hidden="true" />A private
        network, or one whose name is not known
      </li>
      {routeChanges ? (
        <li className={styles.legendItem}>
          Dot over a round: its route changed from the round before
        </li>
      ) : null}
      {findings.loops.length > 0 ? (
        <li className={styles.legendItem}>Red link with “loop”: routing loop</li>
      ) : null}
      {quotes.remarks.length > 0 ? (
        <li className={styles.legendItem}>
          &ldquo;DSCP&rdquo; on a link: the probes&apos; marking changed there
        </li>
      ) : null}
      {quotes.translations.length > 0 ? (
        <li className={styles.legendItem}>
          &ldquo;NAT&rdquo; on a link: the probes&apos; source address changed there
        </li>
      ) : null}
      {quotes.limits.length > 0 ? (
        <li className={styles.legendItem}>
          &ldquo;MTU&rdquo; on a link: the largest packet it carries
        </li>
      ) : null}
      {findings.tunnels.length > 0 ? (
        <li className={styles.legendItem}>
          “MPLS” on a link: inferred MPLS tunnel, hidden routers inside
        </li>
      ) : null}
      {mine.length > 0 ? (
        <li className={styles.legendItem}>
          <span className={`${styles.swatch} ${styles.swatchDevice}`} aria-hidden="true" />
          Square: your device
        </li>
      ) : null}
      {mine.some((o) => o.state === 'problem') ? (
        <li className={styles.legendItem}>
          <span className={`${styles.swatch} ${styles.swatchDeviceProblem}`} aria-hidden="true" />
          Amber ring: interface errors rising or at {NEAR_CAPACITY_PCT}% or more
        </li>
      ) : null}
      <li className={styles.legendItem}>
        Red ring and “!”: forwarding loss at or above {lossPct}%
      </li>
      <li className={styles.legendItem}>Amber link with “+ms”: adds {delayMs} ms or more</li>
      <li className={styles.legendItem}>Dotted link with a number: hops that did not answer</li>
      <li className={styles.legendItem}>“✕”: the trace stopped before the target</li>
      <li className={styles.legendItem}>Thicker links are shared by more vantages</li>
      <li className={styles.legendItem}>“M”: answered with an MPLS label stack</li>
    </ul>
  )
}
