// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Icon } from './Icon'
import styles from './RowActionsMenu.module.css'

/** Where the menu goes: under its button, or above it near the end of the window. */
function placeFor(button: HTMLElement, menu: HTMLElement): { top: number; left: number } {
  const gap = 4
  const at = button.getBoundingClientRect()
  const startsAtTheRight = getComputedStyle(button).direction === 'rtl'
  const below = at.bottom + gap
  const fitsBelow = below + menu.offsetHeight + gap <= window.innerHeight
  const left = startsAtTheRight ? at.left : at.right - menu.offsetWidth
  return {
    top: fitsBelow ? below : Math.max(gap, at.top - gap - menu.offsetHeight),
    left: Math.max(gap, Math.min(left, window.innerWidth - menu.offsetWidth - gap)),
  }
}

export interface RowAction {
  label: string
  /** Accessible name when the visible label alone is ambiguous in a table. */
  ariaLabel?: string
  onSelect: () => void
  disabled?: boolean
  /** Why the action is disabled, shown as the item's title. */
  disabledReason?: string
  tone?: 'danger'
}

/**
 * A row's secondary actions behind one button, so a table row keeps a fixed
 * width instead of a strip of buttons that overflows and hides the last one.
 * The menu is placed on the window, not in the row: a table scrolls inside its
 * own frame, which cut the menu of its last rows off.
 * Keyboard: Enter/Space/ArrowDown opens and focuses the first item, arrows
 * move, Home/End jump, Escape closes and returns focus to the button.
 */
export function RowActionsMenu({ label, actions }: { label: string; actions: RowAction[] }) {
  const [open, setOpen] = useState(false)
  const wrap = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)
  const items = useRef<(HTMLButtonElement | null)[]>([])
  const menuID = useId()

  useLayoutEffect(() => {
    if (!open) return
    // The page may still be scrolling when the button is pressed: the menu goes along.
    const place = () => {
      if (!button.current || !menu.current) return
      const { top, left } = placeFor(button.current, menu.current)
      menu.current.style.top = `${top}px`
      menu.current.style.left = `${left}px`
    }
    place()
    window.addEventListener('scroll', place, true)
    window.addEventListener('resize', place)
    return () => {
      window.removeEventListener('scroll', place, true)
      window.removeEventListener('resize', place)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    function onDoc(e: MouseEvent) {
      if (wrap.current && !wrap.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onDoc)
    items.current.find((item) => item && !item.disabled)?.focus({ preventScroll: true })
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open])

  function close() {
    setOpen(false)
    button.current?.focus()
  }

  function onMenuKey(e: KeyboardEvent<HTMLDivElement>) {
    const enabled = items.current.filter(
      (item): item is HTMLButtonElement => !!item && !item.disabled,
    )
    const at = enabled.indexOf(document.activeElement as HTMLButtonElement)
    const move = (i: number) => enabled[(i + enabled.length) % enabled.length]?.focus()
    switch (e.key) {
      case 'Escape':
        e.preventDefault()
        close()
        break
      case 'ArrowDown':
        e.preventDefault()
        move(at + 1)
        break
      case 'ArrowUp':
        e.preventDefault()
        move(at - 1)
        break
      case 'Home':
        e.preventDefault()
        move(0)
        break
      case 'End':
        e.preventDefault()
        move(enabled.length - 1)
        break
      case 'Tab':
        setOpen(false)
        break
    }
  }

  return (
    <div className={styles.wrap} ref={wrap}>
      <button
        ref={button}
        type="button"
        className={styles.trigger}
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuID : undefined}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' && !open) {
            e.preventDefault()
            setOpen(true)
          }
        }}
      >
        <Icon name="more" size={16} />
      </button>
      {open ? (
        <div
          id={menuID}
          ref={menu}
          className={styles.menu}
          role="menu"
          aria-label={label}
          onKeyDown={onMenuKey}
        >
          {actions.map((action, i) => (
            <button
              key={action.label}
              ref={(el) => {
                items.current[i] = el
              }}
              type="button"
              role="menuitem"
              className={action.tone === 'danger' ? `${styles.item} ${styles.danger}` : styles.item}
              aria-label={action.ariaLabel}
              disabled={action.disabled}
              title={action.disabled ? action.disabledReason : undefined}
              onClick={() => {
                setOpen(false)
                action.onSelect()
              }}
            >
              {action.label}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  )
}
