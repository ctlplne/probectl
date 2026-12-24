// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import styles from './PathOverlay.module.css'
import { Button } from '../components'
import type { PathSnapshot } from '../api/paths'
import { DateTime } from '../time/DateTime'
import { useTime } from '../time/useTime'
import type { RouteChange } from './routeChanges'

type RoundTone = 'ok' | 'warn' | 'bad'

/** A round's state at its target: lossy (bad), stopped short (warn), else ok. */
function roundState(round: PathSnapshot, lossRatio: number): { tone: RoundTone; text: string } {
  const p = round.path
  const target = p.hops.flatMap((h) => h.nodes).find((n) => n.ip === p.target_ip)
  const loss = target ? (target.forwarding_loss_ratio ?? target.loss_ratio) : 0
  if (target && loss >= lossRatio) {
    return { tone: 'bad', text: `target reached, ${Math.round(loss * 100)}% loss at the target` }
  }
  if (!p.destination_reached) return { tone: 'warn', text: 'stopped before the target' }
  return { tone: 'ok', text: 'target reached' }
}

/**
 * PathTimeStrip steps the path view through discovery rounds: one tick per
 * round, oldest on the left, coloured by what happened at the target and
 * named in words for the selected one. Picking a round redraws every
 * vantage as it was at that time.
 */
export function PathTimeStrip({
  rounds,
  selectedId,
  lossRatio,
  onSelect,
  changes,
}: {
  rounds: PathSnapshot[]
  selectedId?: string
  lossRatio: number
  onSelect: (round: PathSnapshot) => void
  /** How each round's route differs from the round before it, by round ID. */
  changes?: ReadonlyMap<string, RouteChange>
}) {
  const { format } = useTime()
  if (rounds.length < 2) return null
  const ordered = [...rounds].sort((a, b) => Date.parse(a.observed_at) - Date.parse(b.observed_at))
  const found = ordered.findIndex((r) => r.id === selectedId)
  const current = found >= 0 ? found : ordered.length - 1
  const state = roundState(ordered[current], lossRatio)
  const change = changes?.get(ordered[current].id)
  const latest = ordered.length - 1
  return (
    <div className={styles.timeStrip} role="group" aria-label="Rounds">
      <span className={styles.timeLabel}>Round</span>
      <Button
        size="sm"
        variant="secondary"
        aria-label="Previous round"
        disabled={current === 0}
        onClick={() => onSelect(ordered[current - 1])}
      >
        ‹
      </Button>
      <ol className={styles.ticks}>
        {ordered.map((round, i) => {
          const s = roundState(round, lossRatio)
          const changed = changes?.get(round.id)
          return (
            <li key={round.id} className={styles.tickItem}>
              {changed ? <span className={styles.changeMark} aria-hidden="true" /> : null}
              <button
                type="button"
                tabIndex={-1}
                className={`${styles.tick} ${styles[`tick_${s.tone}`]} ${i === current ? styles.tickCurrent : ''}`}
                aria-pressed={i === current}
                aria-label={`Round ${i + 1} of ${ordered.length}, ${format(round.observed_at).text}, ${s.text}${changed ? `, ${changed.text}` : ''}`}
                onClick={() => onSelect(round)}
              />
            </li>
          )
        })}
      </ol>
      <Button
        size="sm"
        variant="secondary"
        aria-label="Next round"
        disabled={current === latest}
        onClick={() => onSelect(ordered[current + 1])}
      >
        ›
      </Button>
      <Button
        size="sm"
        variant="secondary"
        disabled={current === latest}
        onClick={() => onSelect(ordered[latest])}
      >
        Latest
      </Button>
      <span className={styles.timeNow} aria-live="polite">
        {current + 1} of {ordered.length} · <DateTime value={ordered[current].observed_at} /> ·{' '}
        {state.text}
        {change ? ` · ${change.text}` : ''}
      </span>
    </div>
  )
}
