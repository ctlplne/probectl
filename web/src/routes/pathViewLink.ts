// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import {
  COLLAPSE_HOPS,
  DEFAULT_GRAPH_OPTIONS,
  DELAY_MS,
  LOSS_PCT,
  MAX_HIGHLIGHT_LENGTH,
  MAX_OPEN_NETWORKS,
  ZOOM_STEPS,
  clampNumber,
  type PathGraphOptions,
} from '../viz/pathViewOptions'

export type PathPanel = 'topology' | 'profile' | 'geo'

/** What the Path page shows, beyond the shared pivot context (test, rounds,
 * time range and selected hop). It lives in the page's own query parameters,
 * so the address and a copied link open the same view. */
export interface PathView {
  graph: PathGraphOptions
  panel: PathPanel
  /** The vantage whose own rounds the page reads; unset is the test's default. */
  vantage?: string
  /** Every vantage on the graph shows its newest round at or before this
   * time (RFC 3339), so a link opened later shows the same rounds. */
  at?: string
}

export const DEFAULT_PATH_VIEW: PathView = { graph: DEFAULT_GRAPH_OPTIONS, panel: 'topology' }

const KEYS = {
  show: 'path_show',
  metric: 'path_metric',
  loss: 'path_loss',
  delay: 'path_delay',
  highlight: 'path_highlight',
  group: 'path_group',
  open: 'path_open',
  zoom: 'path_zoom',
  near: 'path_near',
  far: 'path_far',
  vantages: 'path_vgroup',
  text: 'path_text',
  panel: 'path_panel',
  vantage: 'path_vantage',
  at: 'path_at',
} as const

/** Every query parameter the view owns. */
export const PATH_VIEW_PARAMS: readonly string[] = Object.values(KEYS)

const MAX_NETWORK_KEY_LENGTH = 128

// A vantage as the API names it: the control plane, or agent:<agent id>.
const VANTAGE =
  /^(?:control_plane|agent:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/

// RFC 3339 as the API writes it. A time is kept exactly as written: rounding
// it to milliseconds could land just before a round's own time and show the
// round before it.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/

function hasControlCharacter(value: string) {
  return Array.from(value).some((character) => {
    const code = character.codePointAt(0) ?? 0
    return code < 32 || code === 127
  })
}

function textOf(value: string | null | undefined, max: number): string | undefined {
  if (!value || hasControlCharacter(value)) return undefined
  return Array.from(value).slice(0, max).join('')
}

function vantageOf(value: string | null | undefined): string | undefined {
  return value && VANTAGE.test(value) ? value : undefined
}

/** Milliseconds since the epoch, and the digits below a millisecond. */
function instant(value: string): [number, string] {
  const fraction = /\.(\d+)/.exec(value)?.[1] ?? ''
  return [Date.parse(value.replace(/(\.\d{3})\d+/, '$1')), fraction.padEnd(9, '0').slice(3)]
}

function timeOf(value: string | null | undefined): string | undefined {
  if (!value || value.length > 40 || !RFC3339.test(value)) return undefined
  return Number.isFinite(instant(value)[0]) ? value : undefined
}

function numberOf(value: string | null, range: { min: number; max: number; fallback: number }) {
  return value === null ? range.fallback : clampNumber(value, range.min, range.max, range.fallback)
}

function collapseOf(value: string | null): number {
  const n = Number(value)
  return Number.isInteger(n) && n > COLLAPSE_HOPS.min && n <= COLLAPSE_HOPS.max ? n : 0
}

function vantagesOf(value: string | null): PathGraphOptions['vantages'] {
  return value === 'network' || value === 'country' ? value : 'each'
}

function networkKeys(values: readonly string[]): string[] {
  const keys: string[] = []
  for (const value of values) {
    const key = textOf(value, MAX_NETWORK_KEY_LENGTH)
    if (key && !keys.includes(key)) keys.push(key)
    if (keys.length === MAX_OPEN_NETWORKS) break
  }
  return keys
}

/** Reads the view from a link. A link is untrusted: anything malformed falls
 * back to its default. A vantage is only shaped here; the page uses it once
 * the tenant's own vantage list has it, and the API checks it again. */
export function readPathView(params: URLSearchParams): PathView {
  const metric = params.get(KEYS.metric)
  const zoom = Number(params.get(KEYS.zoom))
  const group = params.get(KEYS.group) === '1'
  const panel = params.get(KEYS.panel)
  const vantage = vantageOf(params.get(KEYS.vantage))
  const at = timeOf(params.get(KEYS.at))
  return {
    graph: {
      show: vantageOf(params.get(KEYS.show)) ?? 'all',
      metric: metric === 'avg' || metric === 'max' ? metric : 'min',
      lossPct: numberOf(params.get(KEYS.loss), LOSS_PCT),
      delayMs: numberOf(params.get(KEYS.delay), DELAY_MS),
      highlight: textOf(params.get(KEYS.highlight), MAX_HIGHLIGHT_LENGTH) ?? '',
      group,
      open: group ? networkKeys(params.getAll(KEYS.open)) : [],
      zoom: Number.isInteger(zoom) && zoom > 0 && zoom < ZOOM_STEPS.length ? zoom : 0,
      collapseNear: collapseOf(params.get(KEYS.near)),
      collapseFar: collapseOf(params.get(KEYS.far)),
      vantages: vantagesOf(params.get(KEYS.vantages)),
      text: params.get(KEYS.text) === '1',
    },
    panel: panel === 'profile' || panel === 'geo' ? panel : 'topology',
    ...(vantage ? { vantage } : {}),
    ...(at ? { at } : {}),
  }
}

/** Returns params with the view's own keys rewritten. A default is left out,
 * so a link names only what the reader changed; every other parameter (the
 * pivot context, a pending task) stays as it is. */
export function writePathView(params: URLSearchParams, view: PathView): URLSearchParams {
  const next = new URLSearchParams(params)
  for (const key of PATH_VIEW_PARAMS) next.delete(key)
  const graph = view.graph
  const show = vantageOf(graph.show)
  if (show) next.set(KEYS.show, show)
  if (graph.metric === 'avg' || graph.metric === 'max') next.set(KEYS.metric, graph.metric)
  if (graph.lossPct !== LOSS_PCT.fallback) next.set(KEYS.loss, String(graph.lossPct))
  if (graph.delayMs !== DELAY_MS.fallback) next.set(KEYS.delay, String(graph.delayMs))
  const highlight = textOf(graph.highlight, MAX_HIGHLIGHT_LENGTH)
  if (highlight) next.set(KEYS.highlight, highlight)
  if (graph.group) {
    next.set(KEYS.group, '1')
    for (const key of networkKeys(graph.open)) next.append(KEYS.open, key)
  }
  if (Number.isInteger(graph.zoom) && graph.zoom > 0 && graph.zoom < ZOOM_STEPS.length) {
    next.set(KEYS.zoom, String(graph.zoom))
  }
  const near = collapseOf(String(graph.collapseNear))
  if (near > 0) next.set(KEYS.near, String(near))
  const far = collapseOf(String(graph.collapseFar))
  if (far > 0) next.set(KEYS.far, String(far))
  const vantages = vantagesOf(graph.vantages)
  if (vantages !== 'each') next.set(KEYS.vantages, vantages)
  if (graph.text) next.set(KEYS.text, '1')
  if (view.panel === 'profile' || view.panel === 'geo') next.set(KEYS.panel, view.panel)
  const vantage = vantageOf(view.vantage)
  if (vantage) next.set(KEYS.vantage, vantage)
  const at = timeOf(view.at)
  if (at) next.set(KEYS.at, at)
  return next
}

/** The latest of the given RFC 3339 times, compared below the millisecond and
 * returned exactly as written. */
export function latestTime(values: readonly string[]): string | undefined {
  let latest: string | undefined
  let latestInstant: [number, string] | undefined
  for (const value of values) {
    const time = timeOf(value)
    if (!time) continue
    const candidate = instant(time)
    if (
      !latestInstant ||
      candidate[0] > latestInstant[0] ||
      (candidate[0] === latestInstant[0] && candidate[1] > latestInstant[1])
    ) {
      latest = time
      latestInstant = candidate
    }
  }
  return latest
}
