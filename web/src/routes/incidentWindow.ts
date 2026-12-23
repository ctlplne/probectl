// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Preset evidence windows around an incident, shared by the incident tools.

import type { Incident } from '../api/incidents'

export type WindowPreset = 'incident' | 'pad15' | 'pad60' | 'lastHour' | 'custom'

const MINUTE = 60_000

function shifted(iso: string, ms: number): string {
  const t = Date.parse(iso)
  return Number.isFinite(t) ? new Date(t + ms).toISOString() : iso
}

/** The time that an incident covers: until it ended, and until now while it is open. That is a
 * minute at least, because nothing was measured in an empty window. */
export function windowOf(
  incident: Pick<Incident, 'status' | 'started_at' | 'last_seen_at' | 'resolved_at'>,
  now = Date.now(),
): { from: string; to: string } {
  const from = incident.started_at
  const open = incident.status === 'open'
  const end = open ? new Date(now).toISOString() : (incident.resolved_at ?? incident.last_seen_at)
  const least = Math.min(Date.parse(from) + MINUTE, now)
  return { from, to: Date.parse(end) < least ? new Date(least).toISOString() : end }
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
