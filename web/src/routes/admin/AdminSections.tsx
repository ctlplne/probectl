// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useId, useState } from 'react'
import { Link } from 'react-router-dom'
import { Field } from '../../components'
import styles from './AdminSections.module.css'
import { ADMIN_SECTIONS, type AdminSectionID } from './adminSectionList'

export function AdminSectionNav({ current }: { current: AdminSectionID }) {
  const [query, setQuery] = useState('')
  const listID = useId()
  const needle = query.trim().toLowerCase()
  const shown = needle
    ? ADMIN_SECTIONS.filter((s) => `${s.title} ${s.keywords}`.toLowerCase().includes(needle))
    : ADMIN_SECTIONS
  return (
    <nav className={styles.nav} aria-label="Admin sections">
      <Field
        label="Find a setting"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="SCIM, NetBox, license…"
        aria-controls={listID}
      />
      <ul id={listID} className={styles.list} role="list">
        {shown.map((s) => (
          <li key={s.id}>
            <Link
              to={`?section=${s.id}`}
              className={styles.link}
              aria-current={s.id === current ? 'page' : undefined}
            >
              {s.title}
            </Link>
          </li>
        ))}
        {shown.length === 0 ? <li className={styles.none}>No section matches “{query}”.</li> : null}
      </ul>
    </nav>
  )
}
