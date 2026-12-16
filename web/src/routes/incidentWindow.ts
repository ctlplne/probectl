// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Preset evidence windows around an incident, shared by the incident tools.

export type WindowPreset = 'incident' | 'pad15' | 'pad60' | 'lastHour' | 'custom'

const MINUTE = 60_000

function shifted(iso: string, ms: number): string {
  const t = Date.parse(iso)
  return Number.isFinite(t) ? new Date(t + ms).toISOString() : iso
}

/** The window a preset names around the incident (the card's own default for 'incident'). */
export function presetWindow(
  preset: Exclude<WindowPreset, 'custom'>,
  incident: { from: string; to: string },
  now = Date.now(),
): { from: string; to: string } {
  switch (preset) {
    case 'pad15':
      return { from: shifted(incident.from, -15 * MINUTE), to: shifted(incident.to, 15 * MINUTE) }
    case 'pad60':
      return { from: shifted(incident.from, -60 * MINUTE), to: shifted(incident.to, 60 * MINUTE) }
    case 'lastHour':
      return { from: new Date(now - 60 * MINUTE).toISOString(), to: new Date(now).toISOString() }
    default:
      return incident
  }
}
