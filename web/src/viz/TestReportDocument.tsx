// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import sheet from './PathSnapshot.module.css'
import styles from './TestReport.module.css'
import type { PathOverlayItem } from '../api/paths'
import { formatDecimal } from '../i18n/number'
import { useI18n } from '../i18n/useI18n'
import { tracerouteText } from './pathOverlay'
import { PathPicture } from './PathSnapshotDocument'
import { utcTime } from './pathSnapshotFile'
import { DEFAULT_GRAPH_OPTIONS } from './pathViewOptions'
import {
  figuresOf,
  lengthOf,
  runsOf,
  sayLine,
  timeMarks,
  valueMarks,
  type Figures,
  type ReportMeasure,
  type Say,
  type Span,
} from './testReport'

export interface TestReportDocumentProps {
  title: string
  /** The number of the circuit or of the ticket. */
  reference?: string
  /** What was measured, and how often: "Ping, every 60 seconds". */
  how: string
  /** Seconds between two measurements, in milliseconds. */
  step: number
  trouble: Span
  /** The time that the charts show: the trouble, and as much before and after it. */
  shown: Span
  measures: readonly ReportMeasure[]
  /** The worst round of each way while it was bad, and the last one of each before that. */
  during: readonly PathOverlayItem[]
  before: readonly PathOverlayItem[]
  /** Private addresses and internal names are left out. */
  hidden: boolean
  madeAt: Date
}

const minute = (ts: number) => new Date(ts).toISOString().slice(0, 16).replace('T', ' ')

function spanText({ from, to }: Span) {
  const [start, end] = [minute(from), minute(to)]
  return `${start} to ${end.slice(0, 10) === start.slice(0, 10) ? end.slice(11) : end} UTC`
}

/** What a test measured of a connection, for somebody who has no account here: a provider, or a
 * customer. It says how it was while it was bad and how it was before. */
export function TestReportDocument(props: TestReportDocumentProps) {
  const { title, reference, how, trouble, shown, measures, during, before, hidden, madeAt } = props
  const { locale } = useI18n()
  const say: Say = (value, unit) => {
    const number = formatDecimal(value, locale, { maximumFractionDigits: value < 10 ? 1 : 0 })
    return unit === '%' ? `${number}%` : `${number} ${unit}`
  }
  const earlier = { from: shown.from, to: trouble.from }
  const later = { from: trouble.to, to: shown.to }
  const who = [...new Set(measures.flatMap(({ lines }) => lines.map((line) => line.who)))]
  return (
    <div className={sheet.page}>
      <article className={sheet.document} data-test-report>
        <header className={sheet.header}>
          <p className={sheet.kicker}>Measurements of a connection</p>
          <h1 className={sheet.title}>{title}</h1>
          <dl className={sheet.facts}>
            {reference ? (
              <>
                <dt>Reference</dt>
                <dd>{reference}</dd>
              </>
            ) : null}
            <dt>When it was bad</dt>
            <dd>
              {spanText(trouble)} ({lengthOf(trouble)})
            </dd>
            <dt>What was measured</dt>
            <dd>{how}</dd>
            <dt>Made</dt>
            <dd>{utcTime(madeAt)}</dd>
          </dl>
        </header>
        <section className={sheet.section} aria-label="In short">
          <h2 className={sheet.heading}>In short</h2>
          <ul className={styles.short}>
            {who.map((one) => (
              <li key={one}>
                <strong>{one}</strong>:{' '}
                {sayLine(one, measures, trouble, earlier, say) ||
                  'nothing stands out in this time.'}
              </li>
            ))}
          </ul>
        </section>
        <section className={sheet.section} aria-label="Before, during and after">
          <h2 className={sheet.heading}>Before, during and after</h2>
          <table className={sheet.hops}>
            <thead>
              <tr>
                <th scope="col">Measured</th>
                <th scope="col">On the way</th>
                <th scope="col">Before</th>
                <th scope="col">While it was bad</th>
                <th scope="col">After</th>
              </tr>
            </thead>
            <tbody>
              {measures.flatMap(({ key, label, unit, lines }) =>
                lines.map((line) => (
                  <tr key={`${key}:${line.who}`}>
                    <th scope="row">{label}</th>
                    <td>{line.who}</td>
                    {[earlier, trouble, later].map((span, i) => (
                      <td key={i}>{figuresText(figuresOf(line, key, span), key, unit, say)}</td>
                    ))}
                  </tr>
                )),
              )}
            </tbody>
          </table>
        </section>
        {measures.map((measure) => (
          <MeasureChart key={measure.key} {...props} measure={measure} say={say} />
        ))}
        {during.length > 0 ? (
          <section className={sheet.section} aria-label="The way while it was bad">
            <h2 className={sheet.heading}>
              The way while it was bad, {utcTime(during[0].observed_at)}
            </h2>
            <PathPicture
              items={during}
              shown={during}
              options={DEFAULT_GRAPH_OPTIONS}
              target={title}
            />
            <pre className={sheet.text}>{during.map(tracerouteText).join('\n\n')}</pre>
          </section>
        ) : null}
        {before.length > 0 ? (
          <section className={sheet.section} aria-label="The way before that">
            <h2 className={sheet.heading}>The way before that</h2>
            <pre className={sheet.text}>{before.map(tracerouteText).join('\n\n')}</pre>
          </section>
        ) : null}
        <footer className={sheet.footer}>
          <p className={styles.line}>
            &quot;Usual&quot; is the value in the middle: half of all measurements were lower. Hops
            that answer slowly or not at all lose nothing by themselves; what counts is what the
            hops after them lose too.
          </p>
          {hidden ? (
            <p className={styles.line}>
              Private addresses are called private-1, private-2 and so on, and the places that
              measured are numbered.
            </p>
          ) : null}
          <p className={styles.line}>
            Measured and written by probectl. All times are UTC. This page is a copy: opening it
            asks no server for anything.
          </p>
        </footer>
      </article>
    </div>
  )
}

function figuresText(figures: Figures | undefined, key: string, unit: string, say: Say) {
  if (!figures) return 'not measured'
  if (key === 'availability') return say(figures.mean, unit)
  const lost = key === 'loss'
  const [usual, worst] = [
    say(lost ? figures.mean : figures.typical, unit),
    say(figures.worst, unit),
  ]
  if (usual === worst) return usual
  return lost ? `${usual} on average, ${worst} at worst` : `usually ${usual}, ${worst} at worst`
}

const WIDTH = 1040
const HEIGHT = 220
const LEFT = 64
const RIGHT = 16
const TOP = 26
const BOTTOM = 28

/** One measure over time as a drawing that needs no script. */
function MeasureChart({
  measure,
  shown,
  trouble,
  step,
  say,
}: TestReportDocumentProps & { measure: ReportMeasure; say: Say }) {
  const { key, label, unit, lines } = measure
  const most = Math.max(...lines.flatMap(({ points }) => points.map((p) => p.value)), 0)
  const values = key === 'availability' ? [0, 25, 50, 75, 100] : valueMarks(most)
  const top = values[values.length - 1]
  const x = (ts: number) =>
    LEFT + ((ts - shown.from) / (shown.to - shown.from)) * (WIDTH - LEFT - RIGHT)
  const y = (value: number) => HEIGHT - BOTTOM - (value / top) * (HEIGHT - TOP - BOTTOM)
  const day = (ts: number) => new Date(ts).toISOString().slice(5, 10)
  const marks = timeMarks(shown)
  return (
    <section className={`${sheet.section} ${styles.chart}`} aria-label={label}>
      <h2 className={sheet.heading}>{`${label} (${unit})`}</h2>
      {lines.length > 1 ? (
        <ul className={styles.legend}>
          {lines.map((line, i) => (
            <li key={line.who}>
              <svg width="28" height="8" aria-hidden="true">
                <line x1="0" y1="4" x2="28" y2="4" className={styles.curve} data-line={i % 6} />
              </svg>
              {line.who}
            </li>
          ))}
        </ul>
      ) : null}
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        className={styles.drawing}
        role="img"
        aria-label={`${label}, ${spanText(shown)}. The figures are in the table above.`}
      >
        <rect
          x={x(trouble.from)}
          y={TOP}
          width={Math.max(2, x(Math.min(trouble.to, shown.to)) - x(trouble.from))}
          height={HEIGHT - TOP - BOTTOM}
          className={styles.trouble}
        />
        <text x={x(trouble.from) + 4} y={TOP - 8} className={styles.mark}>
          bad from {minute(trouble.from).slice(11)} to {minute(trouble.to).slice(11)}
        </text>
        {values.map((value) => (
          <g key={value}>
            <line
              x1={LEFT}
              x2={WIDTH - RIGHT}
              y1={y(value)}
              y2={y(value)}
              className={styles.grid}
            />
            <text x={LEFT - 8} y={y(value) + 4} textAnchor="end" className={styles.mark}>
              {say(value, unit === 'out of 5' ? '' : unit).trim()}
            </text>
          </g>
        ))}
        {marks.map((at, i) => (
          <text key={at} x={x(at)} y={HEIGHT - 8} textAnchor="middle" className={styles.mark}>
            {i === 0 || day(at) !== day(marks[i - 1])
              ? `${day(at)} ${minute(at).slice(11)}`
              : minute(at).slice(11)}
          </text>
        ))}
        {lines.map(({ who, points }, i) =>
          runsOf(points, step, key).map((run) => (
            <polyline
              key={`${who}:${run[0].ts}`}
              points={run.map((p) => `${x(p.ts).toFixed(1)},${y(p.value).toFixed(1)}`).join(' ')}
              className={styles.curve}
              data-line={i % 6}
            />
          )),
        )}
      </svg>
    </section>
  )
}
