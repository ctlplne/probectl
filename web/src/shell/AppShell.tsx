// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import {
  NavigationType,
  Outlet,
  useLocation,
  useNavigationType,
  type Location,
} from 'react-router-dom'
import styles from './AppShell.module.css'
import { Sidebar } from './Sidebar'
import { TopBar } from './TopBar'
import { CommandPalette } from './CommandPalette'
import { SkipLink } from './SkipLink'
import { MobileNavDrawer } from './MobileNavDrawer'
import { DemoModeBanner } from '../demo/DemoModeBanner'
import { DemoWorkspace } from '../demo/DemoWorkspace'
import { useDemoMode } from '../demo/useDemoMode'
import { EditionBanner } from './EditionBanner'
import { NoRoleNotice } from './NoRoleNotice'
import { ProductIdentity } from '../brand/ProductIdentity'

/** What the page shows. Any other part of the address is a filter, which must not move the page. */
function viewOf({ pathname, search }: Location): string {
  const params = new URLSearchParams(search)
  return [pathname, params.get('section'), params.get('incident')].join('\n')
}

export function AppShell() {
  const { active: demoMode } = useDemoMode()
  const location = useLocation()
  const navigation = useNavigationType()
  const mainRef = useRef<HTMLElement>(null)
  const firstRouteRender = useRef(true)
  const previousPathname = useRef(location.pathname)
  const skipNextRouteFocus = useRef(false)
  const view = viewOf(location)
  const shownView = useRef(view)
  const scrolledTo = useRef(new Map<string, number>())
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const openPalette = useCallback(() => setPaletteOpen(true), [])
  const closePalette = useCallback(() => setPaletteOpen(false), [])
  const skipRouteFocusOnce = useCallback(() => {
    skipNextRouteFocus.current = true
  }, [])
  const openMobileNav = useCallback(() => setMobileNavOpen(true), [])
  const closeMobileNav = useCallback(() => setMobileNavOpen(false), [])

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((o) => !o)
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  // The page scrolls inside <main>, so the browser neither starts a new one at its top nor
  // finds the place again on the way back.
  useLayoutEffect(() => {
    if (shownView.current === view) return
    shownView.current = view
    if (mainRef.current)
      mainRef.current.scrollTop =
        navigation === NavigationType.Pop ? (scrolledTo.current.get(location.key) ?? 0) : 0
  }, [location.key, navigation, view])

  useEffect(() => {
    const pathnameChanged = previousPathname.current !== location.pathname
    previousPathname.current = location.pathname
    if (firstRouteRender.current) {
      firstRouteRender.current = false
      return
    }
    // Query-string changes are in-page context/filter/history updates. Moving
    // focus to <main> here would steal it from the selected evidence or entity.
    if (!pathnameChanged) return
    // Some pages have an address for each of their tabs. Whoever goes through those stays there.
    if ((location.state as { keepFocus?: boolean } | null)?.keepFocus) return
    if (skipNextRouteFocus.current) {
      skipNextRouteFocus.current = false
      return
    }
    mainRef.current?.focus()
  }, [location.key, location.pathname, location.state])

  return (
    <div className={styles.shell}>
      <SkipLink />
      <Sidebar />
      <header className={styles.header}>
        <div className={styles.mobileIdentity}>
          <ProductIdentity />
        </div>
        <TopBar
          onOpenPalette={openPalette}
          onOpenNavigation={openMobileNav}
          navigationOpen={mobileNavOpen}
        />
      </header>
      <div className={styles.banners}>
        <DemoModeBanner />
        <EditionBanner />
        <NoRoleNotice />
      </div>
      <main
        id="main-content"
        ref={mainRef}
        className={styles.main}
        tabIndex={0}
        onScroll={(event) => scrolledTo.current.set(location.key, event.currentTarget.scrollTop)}
      >
        <div className={styles.content}>{demoMode ? <DemoWorkspace /> : <Outlet />}</div>
      </main>
      <MobileNavDrawer open={mobileNavOpen} onClose={closeMobileNav} />
      <CommandPalette
        open={paletteOpen}
        onClose={closePalette}
        onRouteCommand={skipRouteFocusOnce}
      />
    </div>
  )
}
