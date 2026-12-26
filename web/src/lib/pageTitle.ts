// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect } from 'react'

let site = 'probectl'
const shown: { title: string; detail: boolean }[] = []

function write() {
  // What one page is about in particular, such as an incident, says more than the page's name.
  const page = [...shown].reverse().find((each) => each.detail) ?? shown.at(-1)
  document.title = page ? `${page.title} · ${site}` : site
}

/** The name behind every page's own. */
export function setSiteTitle(name: string) {
  site = name
  write()
}

/**
 * Names the page in the title of the browser. A screen reader reads that first after each move to another page, and it is
 * all that tells one tab from the next.
 */
export function usePageTitle(title: string | undefined, detail = false) {
  useEffect(() => {
    if (!title) return
    const mine = { title, detail }
    shown.push(mine)
    write()
    return () => {
      shown.splice(shown.indexOf(mine), 1)
      write()
    }
  }, [title, detail])
}
