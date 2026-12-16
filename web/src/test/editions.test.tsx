// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'
import { jsonResponse, defaultFetch } from './fetchStub'
import type { EditionsInfo } from '../api/editions'

/** S-T0 surface: Admin → Editions — the ONE place tiers appear when
 *  unlicensed (hidden-unlicensed doctrine; no lockware elsewhere). */

function licensedFixture(): EditionsInfo {
  return {
    tier: 'msp',
    pricing_model: 'consumption',
    state: 'active',
    customer: 'Reseller GmbH',
    license_id: 'lic_msp_1',
    expires_at: '2026-09-03T23:59:59Z',
    read_only_at: '2026-10-03T23:59:59Z',
    tenant_band: 25,
    trust_anchors: 1,
    meters: ['agents', 'tests', 'results_ingested', 'ingest_bytes', 'flow_events', 'ai_calls'],
    features: [
      { name: 'fips', tier: 'enterprise', licensed: true, mode: 'enabled' },
      { name: 'byok', tier: 'enterprise', licensed: true, mode: 'enabled' },
      {
        name: 'ha_support',
        display_name: 'HA support/SLA',
        tier: 'enterprise',
        licensed: true,
        mode: 'enabled',
      },
      { name: 'provider_plane', tier: 'msp', licensed: true, mode: 'enabled' },
      { name: 'metering', tier: 'msp', licensed: true, mode: 'enabled' },
    ],
  }
}

function stubWith(info: EditionsInfo) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input)
    if (url.endsWith('/v1/editions')) return jsonResponse(info)
    if (url.endsWith('/v1/agents')) return jsonResponse({ items: [] })
    if (url.endsWith('/v1/secrets/health'))
      return jsonResponse({ resolver_running: true, backends: [] })
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

describe('editions card (S-T0)', () => {
  test('core truth: CORE tier, full feature table, everything unlicensed', async () => {
    vi.stubGlobal('fetch', defaultFetch()) // default stub = community shape
    renderApp('/admin?section=editions')

    expect(await screen.findByText('CORE')).toBeInTheDocument()
    expect(screen.getByText(/the full core, free forever/i)).toBeInTheDocument()
    const table = await screen.findByRole('table', {
      name: /commercial features by tier/i,
    })
    // The full feature map renders (8 commercial features), all "Not licensed".
    expect(within(table).getByText('provider_plane')).toBeInTheDocument()
    expect(within(table).getByText('fips')).toBeInTheDocument()
    expect(within(table).getByText('HA support/SLA')).toBeInTheDocument()
    expect(within(table).getAllByText('Not licensed')).toHaveLength(8)
    expect(within(table).queryByText('Enabled')).toBeNull()
  })

  test('licensed truth: tier, customer, expiry, band; grants enabled, rest unlicensed', async () => {
    vi.stubGlobal('fetch', stubWith(licensedFixture()))
    renderApp('/admin?section=editions')

    expect(await screen.findByText('MSP')).toBeInTheDocument()
    expect(screen.getByText(/licensed to Reseller GmbH/)).toBeInTheDocument()
    expect(screen.getByText(/consumption pricing/)).toBeInTheDocument()
    expect(screen.getByText(/tenant band 25/)).toBeInTheDocument()
    expect(screen.getByText(/build trusts 1 license signing key/)).toBeInTheDocument()
    expect(screen.getByText(/results_ingested/)).toBeInTheDocument()
    expect(screen.getByText(/operator-run export only; never phone-home/)).toBeInTheDocument()
    const table = await screen.findByRole('table', {
      name: /commercial features by tier/i,
    })
    const provRow = within(table).getByText('provider_plane').closest('tr')!
    expect(within(provRow).getByText('Enabled')).toBeInTheDocument()
    const fipsRow = within(table).getByText('fips').closest('tr')!
    expect(within(fipsRow).getByText('Enabled')).toBeInTheDocument()
  })

  test('FIPS posture (S-EE1): a validated build shows the active badge + self-test; a plain build shows nothing', async () => {
    // A FIPS artifact running the validated module.
    vi.stubGlobal(
      'fetch',
      stubWith({
        ...licensedFixture(),
        fips: {
          build_tag: true,
          module_active: true,
          enforced: false,
          module_version: 'v1.0.0',
          self_test_passed: true,
        },
      }),
    )
    const { unmount } = renderApp('/admin?section=editions')
    expect(await screen.findByText(/FIPS mode active · v1\.0\.0/)).toBeInTheDocument()
    expect(screen.getByText(/crypto self-test passed/i)).toBeInTheDocument()
    unmount()

    // A standard build reports no FIPS block → no indicator at all (it is a
    // status indicator only, never lockware).
    vi.stubGlobal('fetch', stubWith(licensedFixture()))
    renderApp('/admin?section=editions')
    await screen.findByText('MSP')
    expect(screen.queryByText(/FIPS mode active/)).toBeNull()
  })

  test('keyless build is loud: Admin → Editions says license files cannot be verified (DPR-001)', async () => {
    vi.stubGlobal(
      'fetch',
      stubWith({ tier: 'core', state: 'community', trust_anchors: 0, features: [] }),
    )
    renderApp('/admin?section=editions')
    expect(await screen.findByText('CORE')).toBeInTheDocument()
    expect(screen.getByText('keyless build')).toBeInTheDocument()
    expect(screen.getByText(/license files cannot be verified/)).toBeInTheDocument()
  })

  test('expiry ladder renders: read-only state is loud, never silent', async () => {
    vi.stubGlobal('fetch', stubWith({ ...licensedFixture(), state: 'read_only' }))
    renderApp('/admin?section=editions')

    expect(await screen.findByText(/expired — read-only/i)).toBeInTheDocument()
  })

  test.each(['active', 'grace', 'read_only'] as const)(
    'key rotation respects the server feature mode in %s',
    async (state) => {
      const info = licensedFixture()
      info.state = state
      info.features = info.features.map((feature) => ({
        ...feature,
        mode: state === 'read_only' ? 'read_only' : 'enabled',
      }))
      const fallback = stubWith(info)
      vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
        if (String(input).endsWith('/v1/security/keys')) {
          return jsonResponse({
            items: [
              { version: 1, mode: 'managed', state: 'active', created_at: '2026-09-01T00:00:00Z' },
            ],
          })
        }
        return fallback(input)
      })
      // Key rotation lives with the keys card under Identity & access; the
      // license state it honors comes from the same editions read.
      renderApp('/admin?section=identity')
      const rotate = await screen.findByRole('button', { name: 'Rotate managed key' })
      const reference = screen.getByLabelText('BYOK secret reference (blank = managed rotation)')
      if (state === 'read_only') {
        expect(rotate).toBeDisabled()
        expect(reference).toBeDisabled()
        expect(
          screen.getByText(/key rotation is unavailable while the license is read-only/i),
        ).toBeInTheDocument()
      } else {
        expect(rotate).toBeEnabled()
        expect(reference).toBeEnabled()
      }
    },
  )

  test('a11y: the admin page with the editions card has no axe violations', async () => {
    vi.stubGlobal('fetch', stubWith(licensedFixture()))
    const { container } = renderApp('/admin?section=editions')
    await screen.findByText('MSP')
    expect(await axe(container)).toHaveNoViolations()
  })
})
