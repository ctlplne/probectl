// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { DelayMetric, VantageGrouping } from './pathOverlay'

/** How far zooming widens the graph's columns past the fitted width. */
export const ZOOM_STEPS = [1, 1.4, 1.9, 2.6, 3.4]

/** The Loss ≥ threshold, in percent. */
export const LOSS_PCT = { min: 1, max: 100, fallback: 5 }

/** The Delay ≥ threshold, in milliseconds. */
export const DELAY_MS = { min: 5, max: 1000, fallback: 30 }

/** How many hops each end of the route can collapse into one node. */
export const COLLAPSE_HOPS = { min: 0, max: 30 }

export const MAX_HIGHLIGHT_LENGTH = 128
export const MAX_OPEN_NETWORKS = 64

/** What the reader chose to see on the path graph. The page keeps these in
 * its link, so a copied link opens the same view. */
export interface PathGraphOptions {
  /** 'all', or the one vantage the graph draws. */
  show: string
  metric: DelayMetric
  lossPct: number
  delayMs: number
  highlight: string
  group: boolean
  /** Networks opened again ("Show each hop") while grouping by network. */
  open: string[]
  /** An index into ZOOM_STEPS; 0 fits the graph to the width. */
  zoom: number
  /** Hops collapsed after each vantage, and before the target (0: none). */
  collapseNear: number
  collapseFar: number
  /** Vantages drawn one by one ('each'), or one per network or country. */
  vantages: 'each' | VantageGrouping
  /** Traceroute text instead of the graph. */
  text: boolean
}

export const DEFAULT_GRAPH_OPTIONS: PathGraphOptions = {
  show: 'all',
  metric: 'min',
  lossPct: LOSS_PCT.fallback,
  delayMs: DELAY_MS.fallback,
  highlight: '',
  group: false,
  open: [],
  zoom: 0,
  collapseNear: 0,
  collapseFar: 0,
  vantages: 'each',
  text: false,
}

/** A number the reader typed, held to a range; blank or not a number gives
 * the fallback. */
export function clampNumber(raw: string, min: number, max: number, fallback: number) {
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, n))
}
