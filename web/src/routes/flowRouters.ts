// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { FlowSender } from '../api/flowSenders'
import type { FlowIngestQualityReceipt } from '../api/planes'

/** What a person can say about one router. */
export interface RouterDraft {
  address: string
  name: string
  site: string
}

export type RouterState = 'refused' | 'waiting' | 'problem' | 'sending' | 'quiet'

export interface RouterRow extends RouterDraft {
  /** On the console's list, and so this page's to change. */
  listed: boolean
  state: RouterState
  formats: string[]
  lastRecordAt?: string
}

const FORMATS: Record<FlowIngestQualityReceipt['protocol'], string> = {
  netflow: 'NetFlow',
  netflow5: 'NetFlow v5',
  netflow9: 'NetFlow v9',
  ipfix: 'IPFIX',
  sflow5: 'sFlow',
}

/** The routers people added and the ones that send, as one list. */
export function routerRows(
  listed: FlowSender[],
  receipts: FlowIngestQualityReceipt[],
): RouterRow[] {
  const known = new Map(listed.map((one) => [one.address, one]))
  const addresses = new Set([...known.keys(), ...receipts.map((one) => one.exporter_address)])
  const order: RouterState[] = ['refused', 'problem', 'waiting', 'quiet', 'sending']
  return [...addresses]
    .map((address) => {
      const mine = receipts.filter((one) => one.exporter_address === address)
      // What a router was refused before it was added is history as soon as it is on the list.
      const heard = mine.filter((one) => one.state !== 'refused')
      const has = (state: FlowIngestQualityReceipt['state']) =>
        heard.some((one) => one.state === state)
      const state: RouterState = has('healthy')
        ? 'sending'
        : has('degraded')
          ? 'problem'
          : has('stale')
            ? 'quiet'
            : known.has(address)
              ? 'waiting'
              : 'refused'
      return {
        address,
        name: known.get(address)?.name ?? '',
        site: known.get(address)?.site ?? '',
        listed: known.has(address),
        state,
        formats: [...new Set(mine.map((one) => FORMATS[one.protocol]))].sort(),
        lastRecordAt: heard
          .map((one) => one.last_valid_record_at ?? '')
          .sort()
          .at(-1),
      }
    })
    .sort(
      (a, b) =>
        order.indexOf(a.state) - order.indexOf(b.state) ||
        (a.name || a.address).localeCompare(b.name || b.address),
    )
}
