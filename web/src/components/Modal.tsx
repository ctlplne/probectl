// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, type ReactNode, type RefObject } from 'react'
import { createPortal } from 'react-dom'
import { cn } from '../lib/cn'
import { Button } from './Button'
import { Icon } from './Icon'
import { useDialogFocus } from './useDialogFocus'

export interface ModalProps {
  open: boolean
  onClose: () => void
  title: string
  children: ReactNode
  footer?: ReactNode
  returnFocusRef?: RefObject<HTMLElement | null>
  /** For a dialog that holds a table, a chart or a command to copy. */
  wide?: boolean
}

/** An accessible modal dialog: focus trap, Escape to close, focus restoration.
 *  Use it for a decision the operator must finish. For inspecting a record while
 *  keeping the list visible, use DetailDrawer instead. */
export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  returnFocusRef,
  wide = false,
}: ModalProps) {
  const dialogRef = useDialogFocus(open, onClose, returnFocusRef)
  const titleId = useId()

  if (!open) return null

  return createPortal(
    <div
      className="fixed inset-0 z-modal flex items-start justify-center p-4 pt-[var(--layout-dialog-inset-block)]"
      onMouseDown={onClose}
    >
      <div className="absolute inset-0 bg-foreground/40 animate-overlay-in" aria-hidden="true" />
      <div
        ref={dialogRef}
        className={cn(
          'relative flex max-h-[calc(100dvh-2*var(--layout-dialog-inset-block))] w-full flex-col overflow-hidden rounded-panel border border-border bg-card text-card-foreground shadow-elevation3',
          wide ? 'max-w-4xl' : 'max-w-xl',
        )}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onMouseDown={(e) => e.stopPropagation()}
      >
        {/* A div, not <header>: inside a dialog a header maps to a second
            banner landmark (axe landmark-no-duplicate-banner); the dialog is
            labeled via aria-labelledby. */}
        <div className="flex shrink-0 items-start justify-between gap-4 border-b border-border px-panel-padding py-4">
          <h2 id={titleId} className="text-title font-semibold tracking-snug">
            {title}
          </h2>
          <Button variant="ghost" size="sm" iconOnly onClick={onClose} aria-label="Close dialog">
            <Icon name="close" />
          </Button>
        </div>
        <div
          role="region"
          aria-labelledby={titleId}
          tabIndex={0}
          className="min-h-0 overflow-auto px-panel-padding py-panel-padding focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus"
        >
          {children}
        </div>
        {footer ? (
          <footer className="flex shrink-0 items-center justify-end gap-2 border-t border-border px-panel-padding py-3">
            {footer}
          </footer>
        ) : null}
      </div>
    </div>,
    document.body,
  )
}
