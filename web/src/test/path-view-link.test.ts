// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test } from 'vitest'
import {
  DEFAULT_PATH_VIEW,
  latestTime,
  readPathView,
  writePathView,
  type PathView,
} from '../routes/pathViewLink'
import { MAX_HIGHLIGHT_LENGTH, MAX_OPEN_NETWORKS } from '../viz/pathViewOptions'

const agent = 'agent:0961176d-13bf-4dc4-9be7-5468c4882b59'

const everything: PathView = {
  graph: {
    show: agent,
    metric: 'avg',
    lossPct: 12.5,
    delayMs: 45,
    highlight: 'AS64500 TRANSIT, Paris',
    group: true,
    open: ['AS64500', 'DE-CIX Frankfurt'],
    zoom: 2,
    collapseNear: 3,
    collapseFar: 2,
    vantages: 'network',
    text: true,
  },
  panel: 'profile',
  vantage: agent,
  at: '2026-06-04T12:00:00.123456789Z',
}

describe('path view link', () => {
  test('carries every view option and reads it back unchanged', () => {
    const params = writePathView(new URLSearchParams(), everything)
    expect(readPathView(new URLSearchParams(params.toString()))).toEqual(everything)
  })

  test('names only what differs from the default view', () => {
    expect(writePathView(new URLSearchParams(), DEFAULT_PATH_VIEW).toString()).toBe('')
    expect(readPathView(new URLSearchParams())).toEqual(DEFAULT_PATH_VIEW)
    const metric = writePathView(new URLSearchParams(), {
      ...DEFAULT_PATH_VIEW,
      graph: { ...DEFAULT_PATH_VIEW.graph, metric: 'max' },
    })
    expect(metric.toString()).toBe('path_metric=max')
  })

  test('rewrites only its own parameters', () => {
    const before = new URLSearchParams(
      'ctx_v=1&ctx_filter=path_test%3At1&task=copy-stable-link&path_zoom=3&path_text=1',
    )
    const after = writePathView(before, {
      ...DEFAULT_PATH_VIEW,
      graph: { ...DEFAULT_PATH_VIEW.graph, group: true },
    })
    expect(after.get('ctx_v')).toBe('1')
    expect(after.getAll('ctx_filter')).toEqual(['path_test:t1'])
    expect(after.get('task')).toBe('copy-stable-link')
    expect(after.get('path_group')).toBe('1')
    expect(after.has('path_zoom')).toBe(false)
    expect(after.has('path_text')).toBe(false)
  })

  test('falls back to the default for anything a link cannot mean', () => {
    const view = readPathView(
      new URLSearchParams({
        path_show: 'agent:not-an-id',
        path_vantage: 'control_plane;agent:x',
        path_metric: 'median',
        path_loss: 'abc',
        path_delay: '',
        path_highlight: 'AS64500\u0000',
        path_zoom: '1.5',
        path_near: '99',
        path_far: '-1',
        path_vgroup: 'agent-label',
        path_text: 'yes',
        path_panel: 'map',
        path_at: 'yesterday',
      }),
    )
    expect(view).toEqual(DEFAULT_PATH_VIEW)
  })

  test('holds numbers to the ranges the fields allow', () => {
    const view = readPathView(
      new URLSearchParams({ path_loss: '500', path_delay: '-3', path_zoom: '9' }),
    )
    expect(view.graph.lossPct).toBe(100)
    expect(view.graph.delayMs).toBe(5)
    expect(view.graph.zoom).toBe(0)
  })

  test('accepts only vantages shaped like the API names them', () => {
    expect(readPathView(new URLSearchParams({ path_vantage: 'control_plane' })).vantage).toBe(
      'control_plane',
    )
    expect(readPathView(new URLSearchParams({ path_vantage: agent })).vantage).toBe(agent)
    expect(
      readPathView(new URLSearchParams({ path_vantage: agent.toUpperCase() })).vantage,
    ).toBeUndefined()
    expect(
      readPathView(new URLSearchParams({ path_vantage: 'tenant:00000000' })).vantage,
    ).toBeUndefined()
  })

  test('bounds the highlight and the opened networks', () => {
    const long = 'x'.repeat(MAX_HIGHLIGHT_LENGTH + 40)
    const params = new URLSearchParams({ path_group: '1', path_highlight: long })
    for (let i = 0; i < MAX_OPEN_NETWORKS + 10; i++) params.append('path_open', `AS${64500 + i}`)
    params.append('path_open', 'AS64500')
    params.append('path_open', 'bad\nkey')
    const view = readPathView(params)
    expect(view.graph.highlight).toHaveLength(MAX_HIGHLIGHT_LENGTH)
    expect(view.graph.open).toHaveLength(MAX_OPEN_NETWORKS)
    expect(new Set(view.graph.open).size).toBe(MAX_OPEN_NETWORKS)
    expect(view.graph.open).not.toContain('bad\nkey')
  })

  test('opened networks only mean something while grouping', () => {
    const view = readPathView(new URLSearchParams({ path_open: 'AS64500' }))
    expect(view.graph.open).toEqual([])
  })

  test('keeps a pinned time exactly as written', () => {
    for (const at of [
      '2026-06-04T12:00:00Z',
      '2026-06-04T12:00:00.123456789Z',
      '2026-06-04T17:30:00.5+05:30',
    ]) {
      expect(readPathView(new URLSearchParams({ path_at: at })).at).toBe(at)
    }
    expect(readPathView(new URLSearchParams({ path_at: '2026-06-04 12:00' })).at).toBeUndefined()
    expect(
      readPathView(new URLSearchParams({ path_at: '2026-13-45T99:99:99Z' })).at,
    ).toBeUndefined()
  })

  test('finds the latest time below the millisecond, whatever the offset', () => {
    expect(
      latestTime([
        '2026-06-04T12:00:00.123456Z',
        '2026-06-04T12:00:00.123457Z',
        '2026-06-04T12:00:00.1234Z',
      ]),
    ).toBe('2026-06-04T12:00:00.123457Z')
    expect(latestTime(['2026-06-04T12:00:00.4Z', '2026-06-04T17:30:00.5+05:30'])).toBe(
      '2026-06-04T17:30:00.5+05:30',
    )
    expect(latestTime(['not a time'])).toBeUndefined()
    expect(latestTime([])).toBeUndefined()
  })
})
