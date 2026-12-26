// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useRef } from 'react'
import { useSearchParams } from 'react-router-dom'

/** Does what a command asked a page for with `?task=` in its address, once, and takes it out of there: whoever
 * reloads the page or sends the address on does not want it again. */
export function useTask(task: string, run: () => void) {
  const [params, setParams] = useSearchParams()
  const latest = useRef(run)
  latest.current = run
  const asked = params.get('task') === task
  useEffect(() => {
    if (!asked) return
    latest.current()
    const next = new URLSearchParams(params)
    next.delete('task')
    setParams(next, { replace: true })
  }, [asked, params, setParams])
}
