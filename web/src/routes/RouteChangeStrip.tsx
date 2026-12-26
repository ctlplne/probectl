// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { BGPASPathEvent } from '../api/sdk.gen'
import { useI18n } from '../i18n/useI18n'
import { DateTime } from '../time/DateTime'
import { momentOf } from './routeLookup'

const SLOT_MS = 900_000

/** One bar for each quarter of an hour until a moment, as tall as there were changes in it. */
export function RouteChangeStrip({
  events,
  hours,
  until,
}: {
  events: BGPASPathEvent[]
  hours: number
  until: number
}) {
  const { t } = useI18n()
  const slots = Array.from({ length: hours * 4 }, () => ({ withdrawn: 0, other: 0 }))
  for (const event of events) {
    const back = Math.max(0, Math.floor((until - momentOf(event)) / SLOT_MS)) // two clocks may differ
    const slot = slots[slots.length - 1 - back]
    if (!slot) continue
    if (event.kind === 'withdrawal') slot.withdrawn++
    else slot.other++
  }
  const most = Math.max(1, ...slots.map((slot) => slot.withdrawn + slot.other))
  return (
    <figure className="flex flex-col gap-1" dir="ltr">
      <div
        role="img"
        aria-label={t('route.changes.chart')}
        className="flex h-16 items-end gap-px border-b border-border"
      >
        {slots.map((slot, index) => (
          <span key={index} className="flex min-w-0 flex-1 flex-col justify-end self-stretch">
            <span
              className="bg-status-warning"
              style={{ height: `${(slot.withdrawn * 100) / most}%` }}
            />
            <span className="bg-status-info" style={{ height: `${(slot.other * 100) / most}%` }} />
          </span>
        ))}
      </div>
      <figcaption className="flex flex-wrap justify-between gap-x-4 text-caption text-muted-foreground">
        <DateTime value={until - hours * 3_600_000} />
        <span className="flex gap-4">
          <Key tone="bg-status-info">
            {t('route.change.announcement')} · {t('route.change.path_change')}
          </Key>
          <Key tone="bg-status-warning">{t('route.change.withdrawal')}</Key>
        </span>
        <DateTime value={until} />
      </figcaption>
    </figure>
  )
}

function Key({ tone, children }: { tone: string; children: React.ReactNode }) {
  return (
    <span className="flex items-center gap-1">
      <span aria-hidden="true" className={`inline-block size-2 ${tone}`} />
      {children}
    </span>
  )
}
