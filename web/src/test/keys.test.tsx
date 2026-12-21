// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from './renderApp'
import { jsonResponse, defaultFetch } from './fetchStub'

/** S-T6 surface: the Encryption keys card on Admin — key chain state,
 *  managed rotation, BYOK activation. ee-backed: unlicensed deployments
 *  answer 404 and the card renders NOTHING (hidden-unlicensed). */

const chain = [
  { version: 2, mode: 'managed', state: 'active', created_at: '2026-06-01T00:00:00Z' },
  {
    version: 1,
    mode: 'managed',
    state: 'retired',
    created_at: '2026-01-01T00:00:00Z',
    retired_at: '2026-06-01T00:00:00Z',
  },
]

function licensedFetch(onRotate?: (body: unknown) => void) {
  const base = defaultFetch()
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    if (url.endsWith('/v1/security/keys') && (init?.method ?? 'GET') === 'GET')
      return jsonResponse({ items: chain })
    if (url.endsWith('/v1/security/keys/rotate') && init?.method === 'POST') {
      onRotate?.(JSON.parse(String(init.body)))
      return jsonResponse({
        version: 3,
        mode: 'byok',
        state: 'active',
        created_at: '2026-06-05T00:00:00Z',
      })
    }
    return base(input, init)
  }) as unknown as typeof fetch
}

describe('per-tenant keys / BYOK (S-T6)', () => {
  test('hidden-unlicensed: the default 404 renders no card at all', async () => {
    vi.stubGlobal('fetch', defaultFetch())
    renderApp('/admin?section=identity')
    // Anchor on a sibling card so the page is fully rendered first.
    expect(await screen.findByText('Identity administration')).toBeInTheDocument()
    expect(screen.queryByText(/encryption keys/i)).not.toBeInTheDocument()
  })

  test('licensed: the chain renders with active + retired states', async () => {
    vi.stubGlobal('fetch', licensedFetch())
    renderApp('/admin?section=identity')
    expect(await screen.findByText(/encryption keys/i)).toBeInTheDocument()
    expect(await screen.findByText('v2')).toBeInTheDocument()
    expect(screen.getByText('v1')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    expect(screen.getByText(/retired \(decrypt-only\)/i)).toBeInTheDocument()
  })

  test('BYOK activation posts the secret reference; managed rotation posts no ref', async () => {
    const bodies: unknown[] = []
    vi.stubGlobal(
      'fetch',
      licensedFetch((b) => bodies.push(b)),
    )
    renderApp('/admin?section=identity')
    await userEvent.click(await screen.findByRole('button', { name: /rotate managed key/i }))
    expect(await screen.findByText(/new data seals under v3/i)).toBeInTheDocument()
    expect(bodies[0]).toEqual({ mode: 'managed' })
    await userEvent.selectOptions(screen.getByLabelText('Key mode'), 'byok')
    await userEvent.type(
      screen.getByLabelText(/byok secret reference/i),
      'vault:kv/tenants/acme#kek',
    )
    await userEvent.click(screen.getByRole('button', { name: /activate byok/i }))
    await vi.waitFor(() => expect(bodies).toHaveLength(2))
    expect(bodies[1]).toEqual({ mode: 'byok', byok_ref: 'vault:kv/tenants/acme#kek' })
  })

  // FX-48 (F34): hold your own key posts the KMS key URL and the token
  // reference, and the chain shows which customer key seals each version.
  test('HYOK activation posts the KMS key and token reference and shows the key source', async () => {
    const bodies: unknown[] = []
    chain.unshift({
      version: 3,
      mode: 'hyok',
      state: 'active',
      created_at: '2026-06-05T00:00:00Z',
      kms_key_url: 'https://kms.example.com/v1/transit/keys/acme',
    } as (typeof chain)[number])
    try {
      vi.stubGlobal(
        'fetch',
        licensedFetch((b) => bodies.push(b)),
      )
      renderApp('/admin?section=identity')
      expect(
        await screen.findByText('https://kms.example.com/v1/transit/keys/acme'),
      ).toBeInTheDocument()
      await userEvent.selectOptions(screen.getByLabelText('Key mode'), 'hyok')
      await userEvent.type(
        screen.getByLabelText('KMS transit key URL'),
        'https://kms.example.com/v1/transit/keys/acme',
      )
      await userEvent.type(
        screen.getByLabelText('KMS token secret reference'),
        'vault:kv/tenants/acme#kms-token',
      )
      await userEvent.click(screen.getByRole('button', { name: /activate hyok/i }))
      await vi.waitFor(() => expect(bodies).toHaveLength(1))
      expect(bodies[0]).toEqual({
        mode: 'hyok',
        kms_key_url: 'https://kms.example.com/v1/transit/keys/acme',
        byok_ref: 'vault:kv/tenants/acme#kms-token',
      })
    } finally {
      chain.shift()
    }
  })
})
