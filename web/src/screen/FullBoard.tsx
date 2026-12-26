// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Button } from '../components'
import { useI18n } from '../i18n/useI18n'
import { BoardScreen } from './BoardScreen'

/** A board as large as it fits, for somebody who is signed in, and for as long as they are: in a meeting. A
 * screen on a wall signs in with a code instead. */
export function FullBoard() {
  const { id = '' } = useParams()
  const navigate = useNavigate()
  const { t } = useI18n()
  useEffect(() => {
    const back = () => void navigate(`/dashboards/custom/${id}`, { replace: true })
    // Escape ends the full screen of the browser, which then tells no page about the key.
    const left = () => document.fullscreenElement === null && back()
    const key = (event: KeyboardEvent) => event.key === 'Escape' && back()
    document.addEventListener('fullscreenchange', left)
    document.addEventListener('keydown', key)
    return () => {
      document.removeEventListener('fullscreenchange', left)
      document.removeEventListener('keydown', key)
      if (document.fullscreenElement) void document.exitFullscreen()
    }
  }, [id, navigate])
  return (
    <BoardScreen
      id={id}
      actions={
        <Button size="sm" onClick={() => void navigate(`/dashboards/custom/${id}`)}>
          {t('screen.leave')}
        </Button>
      }
    />
  )
}
