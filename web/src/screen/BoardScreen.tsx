// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from 'react'
import { useCustomDashboard } from '../api/customDashboards'
import { isApiStatus } from '../api/client'
import { useAuth } from '../auth/useAuth'
import { useI18n } from '../i18n/useI18n'
import { usePageTitle } from '../lib/pageTitle'
import { CustomPanel } from '../routes/customDashboards/panels'
import { useAllTests } from '../routes/customDashboards/useAllTests'
import { useTime } from '../time/useTime'
import boards from '../routes/customDashboards/customDashboards.module.css'
import styles from './Screen.module.css'

/** The smallest and the largest letters that a screen gets, in pixels of the root size. */
const SIZES = [12, 72]

/** Makes a board as large as its screen can bear, because somebody reads it from the other end of the
 * hallway: every size hangs on the size of the root, so that is what grows until something would not
 * fit any more. */
function useLargest(content: RefObject<HTMLElement | null>): number {
  const [size, setSize] = useState(0)
  useEffect(() => {
    const root = document.documentElement
    const before = root.style.fontSize
    let timer = 0
    let last = 0
    const fits = () =>
      (content.current?.scrollHeight ?? 0) <= window.innerHeight &&
      root.scrollWidth <= window.innerWidth
    const measure = () => {
      let [small, large] = SIZES
      while (large - small > 0.5) {
        const middle = (small + large) / 2
        root.style.fontSize = `${middle}px`
        if (fits()) small = middle
        else large = middle
      }
      // A chart is drawn anew for its letters, so a hair's breadth is not worth it.
      const next = last && fits() && Math.abs(small - last) < 1 ? last : small
      root.style.fontSize = `${next}px`
      last = next
      setSize(next)
    }
    const later = () => {
      window.clearTimeout(timer)
      timer = window.setTimeout(measure, 300)
    }
    measure()
    window.addEventListener('resize', later)
    const observer = typeof ResizeObserver === 'undefined' ? undefined : new ResizeObserver(later)
    if (content.current) observer?.observe(content.current)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('resize', later)
      observer?.disconnect()
      root.style.fontSize = before
    }
  }, [content])
  return size
}

/** The computer behind the screen does not go to sleep, where the browser can see to that. */
function useAwake() {
  useEffect(() => {
    let lock: WakeLockSentinel | undefined
    const hold = () => {
      if (document.visibilityState !== 'visible' || !('wakeLock' in navigator)) return
      navigator.wakeLock.request('screen').then(
        (held) => (lock = held),
        () => undefined, // the browser does not want to, for example on battery
      )
    }
    hold()
    document.addEventListener('visibilitychange', hold)
    return () => {
      document.removeEventListener('visibilitychange', hold)
      void lock?.release()
    }
  }, [])
}

/** One board and nothing around it, as large as it fits, with the time and a warning when what it shows
 * is old. */
export function BoardScreen({
  id,
  lostSince,
  actions,
}: {
  id: string
  lostSince?: number
  actions?: ReactNode
}) {
  const { t } = useI18n()
  const { tenant } = useAuth()
  const { format } = useTime()
  const board = useCustomDashboard(id, 60_000)
  const tests = useAllTests(true, 30_000)
  const testsByID = useMemo(
    () => new Map((tests.data ?? []).map((test) => [test.id, test])),
    [tests.data],
  )
  const content = useRef<HTMLDivElement>(null)
  const size = useLargest(content)
  useAwake()
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const clock = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(clock)
  }, [])
  usePageTitle(board.data?.name ?? t('screen.title'))

  return (
    <main ref={content} className={styles.screen}>
      <header className={styles.head}>
        <h1>{board.data?.name ?? t('screen.title')}</h1>
        <span className={styles.tenant}>{tenant.name}</span>
        {lostSince ? (
          <p role="alert" className={styles.lost}>
            {t('screen.lost', { time: format(lostSince).text })}
          </p>
        ) : null}
        <time dateTime={new Date(now).toISOString()}>{format(now).text}</time>
        {actions}
      </header>
      {board.data ? (
        // The size is part of the key: a chart measures its letters when it is drawn.
        <div key={size} className={boards.grid}>
          {board.data.layout.panels.map((panel) => (
            <CustomPanel
              key={panel.id}
              panel={panel}
              window={board.data.layout.window}
              testsByID={testsByID}
            />
          ))}
        </div>
      ) : (
        <p>
          {t(
            isApiStatus(board.error, 404)
              ? 'customDashboards.notFound'
              : board.isError
                ? 'customDashboards.loadError'
                : 'screen.loading',
          )}
        </p>
      )}
    </main>
  )
}
