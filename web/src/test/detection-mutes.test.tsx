// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { expect, test, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { DetectionMute } from '../api/detectionMutes'
import { renderApp } from './renderApp'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

const detection = {
  id: 'det-1',
  kind: 'ndr.beaconing',
  plane: 'threat',
  severity: 'warning',
  confidence: 70,
  source: 'ndr-beaconing-default',
  entity: '192.0.2.10',
  title: '192.0.2.10 calls out at a steady interval',
  observed_at: '2026-06-04T12:00:00Z',
}

function serve(refuse = false) {
  const fallback = defaultFetch()
  let mutes: DetectionMute[] = []
  const sent: Array<Record<string, string>> = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input)
      if (path === '/v1/threat/detections')
        return jsonResponse({ items: [detection], detections_running: true })
      if (path === '/v1/threat/mutes' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as Record<string, string>
        sent.push(body)
        if (refuse)
          return jsonResponse({ error: { code: 'internal', message: 'mute refused' } }, 500)
        const saved = {
          id: `mute-${sent.length}`,
          reason: body.reason,
          created_by: 'u_test',
          created_at: '2026-06-04T12:00:00Z',
          kind: body.kind,
          target: body.target,
          expires_at: body.expires_at,
        }
        mutes = [saved, ...mutes]
        return jsonResponse(saved, 201)
      }
      if (path === '/v1/threat/mutes') return jsonResponse({ items: mutes })
      if (path.startsWith('/v1/threat/mutes/') && init?.method === 'DELETE') {
        mutes = mutes.filter((m) => !path.endsWith(m.id))
        return new Response(null, { status: 204 })
      }
      return fallback(input, init)
    }),
  )
  return sent
}

test('a detection is muted with a reason and an end, listed, and unmuted again', async () => {
  const sent = serve()
  renderApp('/security', { me: { permissions: ['threat.read', 'alert.write'] } })
  await userEvent.click(await screen.findByRole('button', { name: `Mute ${detection.title}` }))
  const dialog = await screen.findByRole('dialog', { name: 'Mute detection' })
  const confirm = within(dialog).getByRole('button', { name: 'Mute' })
  expect(confirm).toBeDisabled() // no reason yet
  expect(within(dialog).getByLabelText('What to mute')).toHaveDisplayValue(
    'ndr.beaconing on 192.0.2.10',
  )
  await userEvent.type(within(dialog).getByLabelText(/Reason/), 'nightly backup')
  const before = Date.now()
  await userEvent.click(confirm)
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  expect(sent[0]).toMatchObject({
    kind: 'ndr.beaconing',
    target: '192.0.2.10',
    reason: 'nightly backup',
  })
  const days = (Date.parse(sent[0].expires_at) - before) / 86_400_000
  expect(days).toBeGreaterThan(6.99)
  expect(days).toBeLessThan(7.01)

  const table = await screen.findByRole('table', { name: 'Muted detections' })
  expect(within(table).getByText('nightly backup')).toBeInTheDocument()
  // The row says that it is muted, instead of offering to mute it again.
  const found = screen.getByRole('table', { name: 'Threat detections' })
  expect(await within(found).findByText('muted')).toBeInTheDocument()
  expect(within(found).queryByRole('button', { name: `Mute ${detection.title}` })).toBeNull()
  await userEvent.click(
    within(table).getByRole('button', { name: 'End mute: ndr.beaconing on 192.0.2.10' }),
  )
  await waitFor(() =>
    expect(screen.queryByRole('table', { name: 'Muted detections' })).not.toBeInTheDocument(),
  )
})

test('a kind can be muted everywhere, until someone ends it', async () => {
  const sent = serve()
  renderApp('/security', { me: { permissions: ['threat.read', 'alert.write'] } })
  await userEvent.click(await screen.findByRole('button', { name: `Mute ${detection.title}` }))
  const dialog = await screen.findByRole('dialog', { name: 'Mute detection' })
  await userEvent.selectOptions(within(dialog).getByLabelText('What to mute'), 'kind')
  await userEvent.selectOptions(within(dialog).getByLabelText('For how long'), '')
  await userEvent.type(within(dialog).getByLabelText(/Reason/), 'lab')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Mute' }))
  await waitFor(() => expect(sent).toEqual([{ kind: 'ndr.beaconing', reason: 'lab' }]))
  const table = await screen.findByRole('table', { name: 'Muted detections' })
  expect(within(table).getByText('Every ndr.beaconing')).toBeInTheDocument()
  expect(within(table).getByText('someone ends it')).toBeInTheDocument()
})

test('a refused mute keeps the dialog, and a reader sees no Mute button', async () => {
  serve(true)
  const { unmount } = renderApp('/security', {
    me: { permissions: ['threat.read', 'alert.write'] },
  })
  await userEvent.click(await screen.findByRole('button', { name: `Mute ${detection.title}` }))
  const dialog = await screen.findByRole('dialog', { name: 'Mute detection' })
  await userEvent.type(within(dialog).getByLabelText(/Reason/), 'lab')
  await userEvent.click(within(dialog).getByRole('button', { name: 'Mute' }))
  expect(await screen.findByText('Could not mute')).toBeInTheDocument()
  expect(screen.getByRole('dialog', { name: 'Mute detection' })).toBeInTheDocument()
  unmount()
  renderApp('/security', { me: { permissions: ['threat.read'] } })
  expect(await screen.findByText(detection.title)).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /^Mute / })).not.toBeInTheDocument()
})
