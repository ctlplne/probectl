// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import {
  formatCurrencyUSD,
  formatDecimal,
  formatRatioPercent,
  formatScaledBitRate,
  formatScaledBytes,
} from '../i18n/number'

/** The measures whose short names say little to a reader. */
const MEASURE_NAMES: Record<string, string> = {
  bps: 'Rate',
  pps: 'Packets per second',
  bytes: 'Traffic',
  usd: 'Cost',
  rtt_avg_ms: 'Round trip',
  loss_ratio: 'Loss',
  budget_remaining: 'Budget left',
}

export const measureName = (key: string, label: string) => MEASURE_NAMES[key] ?? label

/** A measure with its unit: 6.4 Mbps rather than 6432000. */
export function measureText(key: string, value: number, locale: string): string {
  if (key === 'bps') return formatScaledBitRate(value, locale)
  if (key === 'bytes') return formatScaledBytes(value, locale)
  if (key === 'usd') return formatCurrencyUSD(value, locale)
  if (key.endsWith('_ratio') || key === 'budget_remaining') return formatRatioPercent(value, locale)
  const text = formatDecimal(value, locale, { maximumFractionDigits: 1 })
  return key.endsWith('_ms') ? `${text} ms` : text
}
