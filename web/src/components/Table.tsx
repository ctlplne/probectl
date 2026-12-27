// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { cn } from '../lib/cn'
import styles from './Table.module.css'

export interface Column<Row> {
  key: string
  header: ReactNode
  render: (row: Row) => ReactNode
  align?: 'start' | 'end'
  numeric?: boolean
  /** Long names, addresses and IDs may break anywhere, so that they do not push the last column out
   * of view. The column still keeps room for a short name. */
  wrap?: boolean
}

export interface TableProps<Row> {
  caption: string
  columns: Column<Row>[]
  rows: Row[]
  rowKey: (row: Row) => string
  empty?: ReactNode
  /**
   * UX-004: hard cap on the number of <tr> actually rendered into the DOM. The
   * caller pages the data in (cursor pagination), but this is the safety bound
   * so a single over-large response can never blow up the DOM at fleet scale.
   * Defaults to MAX_RENDERED_ROWS.
   */
  maxRows?: number
}

/** The default DOM-row ceiling for any single table render (UX-004). */
export const MAX_RENDERED_ROWS = 200

/** Whether an element has more in it than it shows. Only then does it need to be reached by keyboard, to be
 * scrolled: a page of twenty short tables is not twenty stops. In a closed fold an observer says nothing, so it
 * is also measured when its content changes, and is a stop as soon as the fold opens. */
function useScrolls<T extends HTMLElement>(content: unknown) {
  const ref = useRef<T>(null)
  const [scrolls, setScrolls] = useState(false)
  const measure = useCallback(() => {
    const element = ref.current
    if (!element) return
    setScrolls(
      element.scrollHeight > element.clientHeight + 1 ||
        element.scrollWidth > element.clientWidth + 1,
    )
  }, [])
  useEffect(() => {
    const element = ref.current
    if (!element || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    if (element.firstElementChild) observer.observe(element.firstElementChild)
    return () => observer.disconnect()
  }, [measure])
  useEffect(measure, [measure, content])
  return { ref, scrolls }
}

/** On a phone a row of more columns than this is a card, with the name of each column beside its value. */
const COLUMNS_ON_A_PHONE = 2

/** A semantic, accessible data table (the base for the data-dense screens). The roles are written out, because
 * a phone shows the rows as cards, and a browser forgets that a table is one when it is laid out differently. */
export function Table<Row>({
  caption,
  columns,
  rows,
  rowKey,
  empty,
  maxRows = MAX_RENDERED_ROWS,
}: TableProps<Row>) {
  const rendered = rows.length > maxRows ? rows.slice(0, maxRows) : rows
  const truncated = rows.length - rendered.length
  const { ref, scrolls } = useScrolls<HTMLDivElement>(rows)
  return (
    <div
      ref={ref}
      className={cn(
        'max-h-[70vh] overflow-auto rounded-panel border border-border focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-focus',
        columns.length > COLUMNS_ON_A_PHONE && rows.length > 0 && styles.cards,
      )}
      role={scrolls ? 'region' : undefined}
      tabIndex={scrolls ? 0 : undefined}
      onFocus={(event) => {
        if (event.target === event.currentTarget && event.currentTarget.matches(':focus-visible')) {
          // Keep a tall scroll region's focus ring in view after expanding a
          // complete value. Descendant controls keep their own scroll target.
          event.currentTarget.scrollIntoView?.({ block: 'center', inline: 'nearest' })
        }
      }}
      aria-label={scrolls ? `${caption} table region` : undefined}
    >
      <table role="table" className="w-full border-collapse text-data">
        <caption className="sr-only">{caption}</caption>
        <thead role="rowgroup">
          <tr role="row">
            {columns.map((c) => (
              <th
                key={c.key}
                role="columnheader"
                scope="col"
                className={cn(
                  'sticky top-0 z-sticky border-b border-border bg-muted px-cell-inline py-cell-block',
                  'text-left text-caption font-semibold uppercase tracking-wide text-muted-foreground',
                  (c.align === 'end' || c.numeric) && 'text-right',
                )}
              >
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody role="rowgroup">
          {rows.length === 0 ? (
            <tr role="row">
              <td
                role="cell"
                className="px-cell-inline py-6 text-center text-data text-muted-foreground"
                colSpan={columns.length}
              >
                {empty ?? 'No data.'}
              </td>
            </tr>
          ) : (
            <>
              {rendered.map((row) => (
                <tr
                  key={rowKey(row)}
                  role="row"
                  className="h-row transition-colors duration-fast hover:bg-muted/60"
                >
                  {columns.map((c) => (
                    <td
                      key={c.key}
                      role="cell"
                      data-label={typeof c.header === 'string' ? c.header : undefined}
                      className={cn(
                        'border-b border-border px-cell-inline py-cell-block align-middle',
                        (c.align === 'end' || c.numeric) && 'text-right',
                        c.numeric && 'font-mono tabular-nums',
                      )}
                    >
                      {c.wrap ? (
                        <div className="min-w-20 [overflow-wrap:anywhere]">{c.render(row)}</div>
                      ) : (
                        c.render(row)
                      )}
                    </td>
                  ))}
                </tr>
              ))}
              {truncated > 0 && (
                <tr role="row">
                  <td
                    role="cell"
                    className="px-cell-inline py-6 text-center text-data text-muted-foreground"
                    colSpan={columns.length}
                  >
                    Showing {rendered.length} of {rows.length} — load more or refine to see the
                    rest.
                  </td>
                </tr>
              )}
            </>
          )}
        </tbody>
      </table>
    </div>
  )
}
