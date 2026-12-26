// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { expect, test } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { axe } from 'jest-axe'
import { Table } from '../components'
import { overlayLayout } from '../viz/pathOverlayModel'
import type { PathOverlayItem } from '../api/paths'
import { renderApp } from './renderApp'

test('a row says what each of its values is, for a screen that shows it as a card', async () => {
  const { container } = render(
    <Table
      caption="Incidents"
      rows={[{ id: '1', title: 'Trouble', since: '08:00' }]}
      rowKey={(row) => row.id}
      columns={[
        { key: 'title', header: 'What', render: (row) => row.title },
        { key: 'since', header: 'When', render: (row) => row.since },
        { key: 'do', header: <span className="sr-only">Actions</span>, render: () => 'x' },
      ]}
    />,
  )
  // The roles are written out: a browser forgets that it is a table when its rows are laid out as cards.
  const row = within(screen.getByRole('table', { name: 'Incidents' })).getAllByRole('row')[1]
  expect(row).toHaveAttribute('role', 'row')
  const cells = within(row).getAllByRole('cell')
  expect(cells.map((cell) => cell.dataset.label)).toEqual(['What', 'When', undefined])
  // Nothing scrolls here, so there is no stop for the keyboard, and nothing more to listen to.
  expect(container.querySelector('[tabindex]')).toBeNull()
  expect(await axe(container)).toHaveNoViolations()
  const css = readFileSync(resolve(process.cwd(), 'src/components/Table.module.css'), 'utf8')
  expect(css).toMatch(/content: attr\(data-label\)/)
})

test('the filters of a list open behind a button, and are one form on a wide screen', async () => {
  const user = userEvent.setup()
  renderApp('/incidents')
  const toggle = await screen.findByRole('button', { name: 'Filter', hidden: true })
  const form = document.getElementById(toggle.getAttribute('aria-controls') ?? '')
  expect(toggle).toHaveAttribute('aria-expanded', 'false')
  expect(form).not.toHaveAttribute('data-open')
  await user.click(toggle)
  expect(toggle).toHaveAttribute('aria-expanded', 'true')
  expect(form).toHaveAttribute('data-open')
})

test('the drawing of a path ends inside a phone, however long the names of its ends are', () => {
  const hop = (ip: string, ttl: number) => ({
    ttl,
    nodes: [
      { ip, sent: 3, received: 3, loss_ratio: 0, rtt_min_ms: 1, rtt_avg_ms: 2, rtt_max_ms: 3 },
    ],
  })
  const item = {
    vantage: 'agent:a',
    label: 'a',
    agent_name: 'warehouse-north-probe-01',
    round_id: 'r',
    observed_at: '2026-12-27T08:00:00Z',
    path: {
      target: 'checkout.shop.example',
      target_ip: '198.51.100.20',
      destination_reached: true,
      hops: ['10.0.0.1', '10.0.1.1', '192.0.2.1', '192.0.2.9', '198.51.100.20'].map((ip, i) =>
        hop(ip, i + 1),
      ),
      links: [],
    },
  } as unknown as PathOverlayItem
  const options = {
    metric: 'min' as const,
    group: false,
    collapseNear: 0,
    collapseFar: 0,
    vantages: 'each' as const,
    zoom: 0,
  }
  const phone = overlayLayout([item], options, new Set(), 314)
  expect(phone.narrow).toBe(true)
  expect(phone.size.width).toBeLessThanOrEqual(314)
  const desk = overlayLayout([item], options, new Set(), 900)
  expect(desk.narrow).toBe(false)
  expect(desk.size.width).toBeLessThanOrEqual(900)
})
