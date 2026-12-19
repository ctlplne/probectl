// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMemo, type KeyboardEvent } from 'react'
import styles from './PathProfile.module.css'
import { layoutPath, lossTone, summarizePathForGraph, type VizNode } from './layout'
import type { Path } from '../api/paths'
import { useI18n } from '../i18n/useI18n'
import { formatPercentValue, formatUnit } from '../i18n/number'

function fmtMs(ms: number, locale: string) {
  return ms >= 0 ? formatUnit(ms, 'ms', locale, { maximumFractionDigits: ms < 10 ? 1 : 0 }) : '—'
}
function fmtLoss(loss: number, locale: string) {
  return formatPercentValue(loss * 100, locale, { maximumFractionDigits: 0 })
}

const PLOT_H = 180
const TOP = 18
const AXIS_H = 34
// The profile has its own fixed plot width: it used to reuse the topology
// layout's pixel width, so a long route shrank to unreadable text.
const VIEW_W = 960
const LEFT = 56
const RIGHT = 24
const MAX_AXIS_LABELS = 16

/**
 * PathProfile is the latency elevation view of the same merged traceroute the
 * topology graph draws: x = TTL columns (identical layout/ids, so selection is
 * shared), y = per-responder RTT, dots loss-toned, a mean line showing where
 * the latency cliff happens. The topology view stays primary; this answers
 * "where does it get slow" in one glance.
 */
export function PathProfile({
  path,
  selectedId,
  onSelect,
}: {
  path: Path
  selectedId?: string
  onSelect: (node: VizNode) => void
}) {
  const { locale } = useI18n()
  const summarized = useMemo(() => summarizePathForGraph(path, selectedId), [path, selectedId])
  const { nodes } = useMemo(
    () => layoutPath(summarized.path, summarized.branchLabels),
    [summarized],
  )
  const width = VIEW_W

  const measured = useMemo(() => nodes.filter((n) => (n.node?.rtt_avg_ms ?? -1) >= 0), [nodes])
  const maxRtt = useMemo(
    () => Math.max(1, ...measured.map((n) => n.node?.rtt_avg_ms ?? 0)),
    [measured],
  )
  const yFor = (rtt: number) => TOP + (1 - rtt / maxRtt) * PLOT_H

  const columns = useMemo(() => {
    const byX = new Map<number, { x: number; label: string; rtts: number[] }>()
    for (const node of nodes) {
      const entry = byX.get(node.x) ?? {
        x: node.x,
        label: node.isSource ? 'Source' : `TTL ${node.ttl}`,
        rtts: [],
      }
      const rtt = node.node?.rtt_avg_ms
      if (rtt !== undefined && rtt >= 0) entry.rtts.push(rtt)
      byX.set(node.x, entry)
    }
    return [...byX.values()].sort((a, b) => a.x - b.x)
  }, [nodes])
  const columnX = useMemo(() => {
    const step = (VIEW_W - LEFT - RIGHT) / Math.max(1, columns.length - 1)
    return new Map(columns.map((c, i) => [c.x, LEFT + i * step]))
  }, [columns])
  const cxFor = (n: VizNode) => columnX.get(n.x) ?? LEFT
  const labelEvery = Math.max(1, Math.ceil(columns.length / MAX_AXIS_LABELS))

  const meanPoints = columns
    .filter((c) => c.rtts.length > 0)
    .map((c) => {
      const mean = c.rtts.reduce((sum, v) => sum + v, 0) / c.rtts.length
      return `${columnX.get(c.x) ?? LEFT},${yFor(mean)}`
    })
    .join(' ')

  const height = TOP + PLOT_H + AXIS_H

  function activate(node: VizNode, e: KeyboardEvent) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      onSelect(node)
    }
  }

  return (
    <div className={styles.profile} role="group" aria-label={`Latency by hop to ${path.target}`}>
      <svg viewBox={`0 0 ${width} ${height}`} className={styles.svg}>
        {[0, 0.5, 1].map((fraction) => (
          <g key={fraction}>
            <line
              className={styles.grid}
              x1={0}
              x2={width}
              y1={yFor(maxRtt * fraction)}
              y2={yFor(maxRtt * fraction)}
            />
            <text className={styles.gridLabel} x={4} y={yFor(maxRtt * fraction) - 4}>
              {fmtMs(maxRtt * fraction, locale)}
            </text>
          </g>
        ))}

        {meanPoints.length > 0 ? (
          <polyline className={styles.meanLine} points={meanPoints} />
        ) : null}

        {measured.map((n) => {
          // Loss that carries on toward the target; a router that only
          // rate-limits its own replies is not painted as a problem.
          const tone = lossTone(n.node?.forwarding_loss_ratio ?? n.lossRatio)
          const cls = [styles.dot, styles[tone], n.id === selectedId ? styles.selected : '']
            .filter(Boolean)
            .join(' ')
          const rtt = n.node?.rtt_avg_ms ?? 0
          const ariaLabel = n.isSource
            ? undefined
            : `Hop ${n.ttl}, ${n.branchLabel}, ${n.ip}, ${fmtMs(rtt, locale)}, ${fmtLoss(
                n.lossRatio,
                locale,
              )} loss`
          return (
            <g
              key={n.id}
              className={cls}
              transform={`translate(${cxFor(n)} ${yFor(rtt)})`}
              tabIndex={n.isSource ? -1 : 0}
              role={n.isSource ? undefined : 'button'}
              aria-pressed={n.isSource ? undefined : n.id === selectedId}
              aria-label={ariaLabel}
              onClick={() => !n.isSource && onSelect(n)}
              onKeyDown={(e) => !n.isSource && activate(n, e)}
            >
              <circle r={6} />
            </g>
          )
        })}

        {columns.map((c, i) =>
          i % labelEvery === 0 || i === columns.length - 1 ? (
            <text
              key={c.x}
              className={styles.axisLabel}
              x={columnX.get(c.x) ?? LEFT}
              y={TOP + PLOT_H + 22}
              textAnchor="middle"
            >
              {c.label}
            </text>
          ) : null,
        )}
      </svg>
    </div>
  )
}
