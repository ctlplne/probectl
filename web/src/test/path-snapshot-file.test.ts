// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { afterEach, describe, expect, test } from 'vitest'
import { readOnlyMarkup, snapshotDocument, snapshotStyles, utcTime } from '../viz/pathSnapshotFile'

afterEach(() => document.querySelectorAll('style[data-test-sheet]').forEach((s) => s.remove()))

function sheet(css: string) {
  const style = document.createElement('style')
  style.setAttribute('data-test-sheet', '')
  style.textContent = css
  document.head.append(style)
}

describe('the snapshot file', () => {
  test("carries the light theme's tokens and only the rules its markup uses", () => {
    sheet(`
      :root { color-scheme: light; --background: 45 33% 95%; --space-2: 0.5rem; }
      [data-theme='dark'] { --background: 167 16% 8%; }
      .hop_a1 { fill: hsl(var(--background)); }
      .unused_b2 { fill: red; }
      .graph_c3 .label_d4 { font-size: var(--space-2); }
      @media print { .hop_a1 { stroke: none; } .unused_b2 { stroke: none; } }
      @media (prefers-color-scheme: dark) { .hop_a1 { fill: black; } }
      @media (prefers-reduced-motion: reduce) { :root { --motion-fast: 0ms; } }
    `)
    const css = snapshotStyles(document, '<svg class="graph_c3"><g class="hop_a1 x"></g></svg>')
    expect(css).toMatch(/--background: 45 33% 95%;/)
    expect(css).toMatch(/color-scheme: light;/)
    expect(css).not.toMatch(/167 16% 8%/)
    expect(css).toMatch(/\.hop_a1 \{/)
    expect(css).toMatch(/\.graph_c3 \.label_d4/)
    expect(css).not.toMatch(/unused_b2/)
    expect(css).toMatch(/@media print \{\s*\.hop_a1 \{ ?stroke: none;? ?\}\s*\}/)
    expect(css).not.toMatch(/prefers-color-scheme/)
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*:root/)
  })

  test('runs no script and fetches nothing, whatever the names in it say', () => {
    const html = snapshotDocument({
      title: 'Path to <script>alert(1)</script>',
      styles: '.x { color: red; }',
      markup: '<p>hop &lt;img src=x onerror=alert(3)&gt;</p>',
    })
    expect(html.startsWith('<!doctype html>')).toBe(true)
    expect(html).toContain(
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">`,
    )
    expect(html).toContain('<title>Path to &lt;script&gt;alert(1)&lt;/script&gt;</title>')
    expect(html).not.toMatch(/<script|<img/i)
    expect(html).toContain('<html lang="en" data-theme="light">')
  })

  test('styles cannot end their own element early', () => {
    const html = snapshotDocument({
      title: 'Path',
      styles: '.x { color: red; } </style><script>alert(2)</script>',
      markup: '',
    })
    // The one closing tag is the file's own; what follows the styles' text
    // stays inside the style element, where a browser runs nothing.
    expect(html.match(/<\/style/gi)).toHaveLength(1)
    expect(html).toContain('<\\/style><script>alert(2)</script>\n</style>')
  })

  test('says nothing in it is a control', () => {
    const root = document.createElement('div')
    root.innerHTML =
      '<svg role="group"><g role="button" tabindex="0" aria-pressed="false" aria-label="hop 1.1.1.1"></g></svg>'
    const markup = readOnlyMarkup(root)
    expect(markup).toContain('<g role="img" aria-label="hop 1.1.1.1"></g>')
    expect(markup).not.toMatch(/tabindex|aria-pressed|role="button"/)
  })

  test('writes times as a provider reads them', () => {
    expect(utcTime('2026-12-20T08:50:00.123Z')).toBe('2026-12-20 08:50:00 UTC')
    expect(utcTime(new Date('2026-12-20T08:50:00+05:30'))).toBe('2026-12-20 03:20:00 UTC')
    expect(utcTime('not a time')).toBe('not a time')
  })
})
