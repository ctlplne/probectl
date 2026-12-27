/* SPDX-License-Identifier: BUSL-1.1 */
/* Use of this source code is governed by the Business Source License 1.1
 * in the LICENSE file at the root of this repository; on its Change Date
 * each version converts to the Mozilla Public License 2.0. */

import { render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { Table } from '../components/Table'

afterEach(() => vi.restoreAllMocks())

const table = (rows: string[]) => (
  <details>
    <summary>Original records</summary>
    <Table
      caption="Counters"
      columns={[{ key: 'name', header: 'Name', render: (row: string) => row }]}
      rows={rows}
      rowKey={(row) => row}
    />
  </details>
)

// An observer of sizes says nothing about what lies in a closed fold. Such a table was no stop for the keyboard until
// something else on the page changed its size.
test('a long table in a closed fold is a stop for the keyboard as soon as the fold opens', () => {
  const height = vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockReturnValue(100)
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(100)
  const { rerender } = render(table(['one']))
  expect(screen.queryByLabelText('Counters table region')).toBeNull()
  height.mockReturnValue(900)
  rerender(table(['one', 'two', 'three']))
  expect(screen.getByLabelText('Counters table region')).toHaveAttribute('tabindex', '0')
})
