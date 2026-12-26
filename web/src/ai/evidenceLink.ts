// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { Evidence } from '../api/ai'

/** Where the console shows what a piece of evidence is about, so that a reader can check it. */
export function evidenceHref(e: Pick<Evidence, 'ref' | 'plane' | 'fields'>): string | undefined {
  const ref = e.ref ?? ''
  if (ref.startsWith('/')) return ref
  const at = ref.indexOf(':')
  const [kind, id] = at < 0 ? ['', ''] : [ref.slice(0, at), encodeURIComponent(ref.slice(at + 1))]
  const incident = e.fields?.incident_id
  switch (id ? kind : '') {
    case 'test':
      return `/targets?test_id=${id}`
    case 'incident':
      return `/incidents?incident=${id}`
    case 'agent':
      return '/admin?section=fleet'
    case 'change':
      return '/incidents?view=changes'
    default:
      if (typeof incident === 'string' && incident)
        return `/incidents?incident=${encodeURIComponent(incident)}`
      return e.plane === 'flow' ? '/planes/flow' : undefined
  }
}
