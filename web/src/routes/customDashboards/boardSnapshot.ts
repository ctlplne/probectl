// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import styles from './customDashboards.module.css'
import { readOnlyMarkup, snapshotDocument, snapshotStyles } from '../../viz/pathSnapshotFile'

/** What only works in the live console: controls, a chart's cursor, a fold to open. */
const LIVE_ONLY =
  'button, input, select, textarea, details, .u-over, .u-under, .u-cursor-x, .u-cursor-y'

/**
 * A board as one HTML file: what its panels show at this moment, in the reader's theme.
 * The file runs no script and fetches nothing, so anybody can open it, without an account
 * and without reaching this server. Links go, since they would only name the server.
 */
export function boardSnapshot(board: HTMLElement, title: string, note: string): string {
  const doc = board.ownerDocument
  const copy = board.cloneNode(true) as HTMLElement
  const drawn = board.querySelectorAll('canvas')
  copy.querySelectorAll('canvas').forEach((canvas, i) => {
    // A copied canvas is empty: the picture has to be taken from the one on the page.
    const image = doc.createElement('img')
    image.src = drawn[i].toDataURL('image/png')
    image.alt = ''
    image.style.cssText = canvas.style.cssText
    canvas.replaceWith(image)
  })
  copy.querySelectorAll(LIVE_ONLY).forEach((el) => el.remove())
  copy.querySelectorAll('a').forEach((link) => {
    const text = doc.createElement('span')
    text.className = link.className
    text.append(...link.childNodes)
    link.replaceWith(text)
  })
  const main = doc.createElement('main')
  main.className = styles.snapshot
  const heading = doc.createElement('h1')
  heading.className = styles.snapshotTitle
  heading.textContent = title
  const about = doc.createElement('p')
  about.className = styles.note
  about.textContent = note
  main.append(heading, about, copy)
  const host = doc.createElement('div')
  host.append(main)
  const markup = readOnlyMarkup(host)
  return snapshotDocument({ title, styles: snapshotStyles(doc, markup, true), markup })
}
