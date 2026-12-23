// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'
import { Providers } from '../App'
import { AppRoutes } from '../routes/AppRoutes'
import { jsonResponse, defaultFetch } from './fetchStub'
import { mainColor, withMainColor, withoutMainColor } from '@ee/provider/brandColor'

/** Chooses a tenant in one of the console's forms, once the list of them is there. */
async function chooseTenant(form: string, id: string) {
  const picker = await screen.findByLabelText(`Tenant (${form})`)
  await within(picker).findByRole('option', { name: /Acme Industries/ })
  await userEvent.selectOptions(picker, id)
}

/** S-T1 surface: the provider/operator console at /provider — a visually-
 *  separate privilege domain (no tenant shell, no tenant indicator), hidden
 *  behind a 404 when the deployment is unlicensed. */

const operator = {
  id: 'op_1',
  email: 'root@msp.example',
  name: 'Root',
  role: 'admin',
  status: 'active',
  enrolled: true,
}
const tenants = [
  {
    id: 'tn_1',
    slug: 'acme',
    name: 'Acme Industries',
    status: 'active',
    isolation_model: 'pooled',
    created_at: '2026-06-01T00:00:00Z',
  },
  {
    id: 'tn_2',
    slug: 'globex',
    name: 'Globex',
    status: 'suspended',
    isolation_model: 'siloed',
    residency: 'eu',
    created_at: '2026-06-02T00:00:00Z',
  },
]

test('the provider brand editor keeps the selected customer and saved revision together', async () => {
  const user = userEvent.setup()
  const fallback = providerStub()
  const png =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGPwTGoHAAIqATNiOKEkAAAAAElFTkSuQmCC'
  const logo = new File([Uint8Array.from(atob(png), (byte) => byte.charCodeAt(0))], 'acme.png', {
    type: 'image/png',
  })
  const palette = { '--primary': '28 85% 30%', '--primary-foreground': '0 0% 100%' }
  let write: { path: string; etag: string | null; document: unknown } | undefined
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input)
      if (path.endsWith('/tn_1/brand')) {
        if (init?.method === 'PUT') {
          write = {
            path,
            etag: new Headers(init.headers).get('If-Match'),
            document: JSON.parse(String(init.body)),
          }
          return new Response(JSON.stringify(write.document), { headers: { ETag: '"8"' } })
        }
        return new Response(JSON.stringify({ name: 'Saved Acme', domain: 'acme.example' }), {
          headers: { ETag: '"7"' },
        })
      }
      return fallback(input, init)
    }),
  )
  renderApp('/provider')
  expect(screen.getByText('Loading page…')).toBeInTheDocument()
  expect(
    screen.getByText('probectl').parentElement?.querySelector('svg[aria-hidden="true"]'),
  ).toBeInTheDocument()
  await user.click(await screen.findByRole('button', { name: 'Brand Acme Industries' }))
  const form = await screen.findByRole('form', { name: 'Brand for Acme Industries' })
  const name = within(form).getByLabelText('Product name')
  await waitFor(() => expect(name).toHaveValue('Saved Acme'))
  await user.clear(name)
  await user.type(name, 'Acme Network')
  const domain = within(form).getByLabelText('Custom domain')
  await user.clear(domain)
  await user.type(domain, 'portal.acme.example')
  const colors = within(form).getByLabelText('Color overrides')
  fireEvent.change(within(form).getByLabelText('Main color'), { target: { value: '#0066cc' } })
  expect(colors).toHaveValue(
    JSON.stringify({ '--primary': '210 100% 40%', '--primary-foreground': '0 0% 100%' }, null, 2),
  )
  await user.click(within(form).getByRole('button', { name: "Back to probectl's color" }))
  expect(colors).toHaveValue('{}')
  await user.clear(colors)
  // What is no palette yet cannot take a color.
  expect(within(form).getByLabelText('Main color')).toBeDisabled()
  await user.paste(JSON.stringify(palette))
  await user.upload(within(form).getByLabelText('Logo PNG'), logo)
  expect(await within(form).findByRole('button', { name: 'Remove logo' })).toBeEnabled()
  await user.click(within(form).getByRole('button', { name: 'Save brand' }))
  await waitFor(() =>
    expect(write).toEqual({
      path: '/provider/v1/tenants/tn_1/brand',
      etag: '"7"',
      document: {
        name: 'Acme Network',
        domain: 'portal.acme.example',
        logo_data_uri: `data:image/png;base64,${png}`,
        colors: palette,
      },
    }),
  )
  expect(await within(form).findByText('Customer brand saved.')).toBeInTheDocument()
  expect(within(form).queryByLabelText(/powered by/i)).not.toBeInTheDocument()
})

test('a main color sets the buttons and a text on them that can be read', () => {
  for (const [hex, fill, text] of [
    ['#0066cc', '210 100% 40%', '0 0% 100%'],
    ['#ffcc00', '48 100% 50%', '0 0% 0%'],
    ['#000000', '0 0% 0%', '0 0% 100%'],
    ['#ffffff', '0 0% 100%', '0 0% 0%'],
    ['#e4002b', '349 100% 45%', '0 0% 100%'],
  ]) {
    const palette = withMainColor({ '--muted': '0 0% 90%' }, hex)
    expect(palette).toEqual({
      '--muted': '0 0% 90%',
      '--primary': fill,
      '--primary-foreground': text,
    })
    const again = mainColor(palette)!
    // Whole percents round a color by a step or two, which nobody can see.
    for (const at of [1, 3, 5])
      expect(
        Math.abs(parseInt(again.slice(at, at + 2), 16) - parseInt(hex.slice(at, at + 2), 16)),
      ).toBeLessThanOrEqual(3)
    expect(withoutMainColor(palette)).toEqual({ '--muted': '0 0% 90%' })
  }
  expect(mainColor({})).toBeUndefined()
  expect(mainColor({ '--primary': 'blue' })).toBeUndefined()
})

test('the provider brand editor applies the server byte limit to multibyte names', async () => {
  const user = userEvent.setup()
  const fallback = providerStub()
  let writes = 0
  let writtenName = ''
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/tn_1/brand')) {
        if (init?.method === 'PUT') {
          writes += 1
          writtenName = (JSON.parse(String(init.body)) as { name: string }).name
          return new Response(JSON.stringify({ name: writtenName }), {
            headers: { ETag: '"8"' },
          })
        }
        return new Response(JSON.stringify({ name: 'Saved Acme' }), {
          headers: { ETag: '"7"' },
        })
      }
      return fallback(input, init)
    }),
  )
  renderApp('/provider')
  await user.click(await screen.findByRole('button', { name: 'Brand Acme Industries' }))
  const form = await screen.findByRole('form', { name: 'Brand for Acme Industries' })
  const name = within(form).getByLabelText('Product name')
  await waitFor(() => expect(name).toHaveValue('Saved Acme'))
  fireEvent.change(name, { target: { value: '界'.repeat(41) } })
  await user.click(within(form).getByRole('button', { name: 'Save brand' }))
  expect(await within(form).findByRole('alert')).toHaveTextContent('120 UTF-8 bytes')
  expect(writes).toBe(0)
  fireEvent.change(name, { target: { value: '界'.repeat(40) } })
  await user.click(within(form).getByRole('button', { name: 'Save brand' }))
  await waitFor(() => expect(writes).toBe(1))
  expect(writtenName).toBe('界'.repeat(40))
})
const fleet = [
  {
    tenant_id: 'tn_1',
    tenant_slug: 'acme',
    tenant_name: 'Acme Industries',
    tenant_status: 'active',
    agents_total: 3,
    agents_online: 2,
    agents_stale: 1,
    versions: { '0.3.0': 3 },
  },
  {
    tenant_id: 'tn_2',
    tenant_slug: 'globex',
    tenant_name: 'Globex',
    tenant_status: 'suspended',
    agents_total: 1,
    agents_online: 1,
    agents_stale: 0,
    versions: { '0.2.9': 1 },
  },
]
const grants = [
  {
    id: 'bg_1',
    operator_email: 'root@msp.example',
    tenant_id: 'tn_1',
    reason: 'incident #42',
    scope: 'read',
    expires_at: '2026-06-05T12:00:00Z',
    use_count: 2,
    state: 'active',
  },
  {
    id: 'bg_2',
    operator_email: 'root@msp.example',
    tenant_id: 'tn_2',
    reason: 'migration check',
    scope: 'read',
    expires_at: '2026-06-05T12:00:00Z',
    use_count: 0,
    state: 'pending',
  },
]

function providerStub(opts?: { loggedIn?: boolean; readOnly?: boolean; tier?: string }) {
  const loggedIn = opts?.loggedIn ?? true
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    const method = init?.method ?? 'GET'
    if (url.endsWith('/provider/v1/me'))
      return loggedIn
        ? jsonResponse({ operator })
        : jsonResponse({ error: { code: 'unauthorized', message: 'no session' } }, 401)
    if (url.endsWith('/provider/v1/auth/login') && method === 'POST')
      return jsonResponse({ operator, token: 't' })
    if (url.endsWith('/provider/v1/license'))
      return jsonResponse({
        tier: opts?.tier ?? 'msp',
        pricing_model: 'consumption',
        state: opts?.readOnly ? 'read_only' : 'active',
        customer: 'MSP Test GmbH',
        tenant_band: 25,
      })
    if (url.endsWith('/provider/v1/tenants') && method === 'GET')
      return jsonResponse({ items: tenants })
    if (url.endsWith('/provider/v1/tenants') && method === 'POST')
      return jsonResponse(
        {
          id: 'tn_new',
          slug: 'silo-co',
          name: 'Silo Co',
          status: 'active',
          isolation_model: 'siloed',
          residency: 'eu',
        },
        201,
      )
    if (url.endsWith('/provider/v1/fleet')) return jsonResponse({ items: fleet })
    if (url.endsWith('/provider/v1/breakglass') && method === 'GET')
      return jsonResponse({ items: grants })
    if (url.endsWith('/provider/v1/operators') && method === 'GET')
      return jsonResponse({ items: [operator] })
    if (url.endsWith('/provider/v1/operators') && method === 'POST')
      return jsonResponse({ enroll_token: 'op_enroll_tok' }, 201)
    if (url.includes('/provider/v1/audit') && method === 'GET')
      return jsonResponse({
        items: [
          {
            seq: 42,
            actor: 'root@msp.example',
            action: 'provider.breakglass_request',
            target: 'g_1',
            data: { tenant: 'tn_1', reason: 'incident #42' },
            prev_hash: 'a',
            hash: 'b',
            created_at: '2026-06-05T09:00:00Z',
          },
          {
            seq: 41,
            actor: 'root@msp.example',
            action: 'provider.tenant_provision',
            target: 'tn_2',
            data: {},
            prev_hash: '0',
            hash: 'a',
            created_at: '2026-06-05T08:00:00Z',
          },
          {
            seq: 40,
            actor: 'root@msp.example',
            action: 'provider.governance_set',
            target: 'tn_1',
            data: {
              ai_remote_egress: { old: false, new: false },
              classification_overrides: 0,
              prior_policy_existed: true,
              redact_export: { old: false, new: true },
            },
            prev_hash: '-',
            hash: '0',
            created_at: '2026-06-05T07:00:00Z',
          },
        ],
        next: 41,
        order: 'desc',
      })
    if (url.includes('/provider/v1/usage') && method === 'GET')
      return jsonResponse({
        items: [
          {
            tenant_id: 'tn_1',
            tenant_slug: 'acme',
            meter: 'results_ingested',
            kind: 'counter',
            period_start: '2026-06-05T00:00:00Z',
            period_end: '2026-06-06T00:00:00Z',
            value: 1042,
            unit: 'count',
          },
          {
            tenant_id: 'tn_1',
            tenant_slug: 'acme',
            meter: 'agents',
            kind: 'gauge',
            period_start: '2026-06-05T00:00:00Z',
            period_end: '2026-06-06T00:00:00Z',
            value: 3,
            unit: 'count',
          },
          {
            tenant_id: 'tn_2',
            tenant_slug: 'globex',
            meter: 'ai_calls',
            kind: 'counter',
            period_start: '2026-06-05T00:00:00Z',
            period_end: '2026-06-06T00:00:00Z',
            value: 7,
            unit: 'count',
          },
        ],
        meters: ['agents', 'tests', 'results_ingested', 'ingest_bytes', 'flow_events', 'ai_calls'],
      })
    if (url.includes('/provider/v1/tenants/tn_1/quotas') && method === 'PUT')
      return jsonResponse({ tenant_id: 'tn_1', max_agents: 5, max_tests: null })
    if (url.endsWith('/provider/v1/fairness') && method === 'GET')
      return jsonResponse({
        items: [
          {
            tenant_id: 'tn_1',
            policy: {
              results_per_sec: 100,
              device_metrics_per_sec: 25,
              otlp_series_per_sec: 30,
              queries_per_min: 60,
              burst_seconds: 10,
            },
            ingest: {
              results_ingested: {
                admitted_calls: 900,
                admitted_units: 900,
                shed_calls: 40,
                shed_units: 40,
              },
            },
            queries: { allowed: 50, rejected_concurrency: 0, rejected_budget: 13, in_flight: 1 },
          },
          {
            tenant_id: 'tn_2',
            policy: {},
            ingest: {},
            queries: { allowed: 4, rejected_concurrency: 0, rejected_budget: 0, in_flight: 0 },
          },
        ],
        overrides: {},
      })
    if (url.includes('/provider/v1/tenants/tn_1/fairness') && method === 'PUT')
      return jsonResponse({
        results_per_sec: 250,
        flow_events_per_sec: 0,
        device_metrics_per_sec: 25,
        otlp_series_per_sec: 30,
        queries_per_min: 0,
        query_concurrency: 4,
      })
    if (url.includes('/provider/v1/tenants/tn_1/governance') && method === 'GET')
      return jsonResponse({
        classifications: {
          ip_address: 'pii',
          hostname: 'internal',
          credential: 'restricted',
          email: 'pii',
          asn: 'public',
        },
        redact_from: 'pii',
        redact_export: false,
        residency: 'eu',
        isolation_model: 'siloed',
        retention_days: 30,
        byok: 'byok',
      })
    if (url.includes('/provider/v1/tenants/tn_1/governance') && method === 'PUT')
      return jsonResponse({ ok: true })
    if (url.includes('/provider/v1/tenants/tn_1/suspend') && method === 'POST')
      return jsonResponse({ ...tenants[0], status: 'suspended' })
    return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
  }) as unknown as typeof fetch
}

describe('provider console (S-T1)', () => {
  test('provider operator can switch both shipped themes in its separate console', async () => {
    vi.stubGlobal('fetch', providerStub())
    renderApp('/provider')
    await screen.findByText('Monthly client reports')
    const initial = document.documentElement.dataset.theme
    const action = screen.getByRole('button', { name: `Switch theme (current: ${initial})` })
    await userEvent.click(action)
    const other = initial === 'light' ? 'dark' : 'light'
    expect(document.documentElement.dataset.theme).toBe(other)
    expect(document.documentElement.classList.contains('dark')).toBe(other === 'dark')
    await userEvent.click(screen.getByRole('button', { name: `Switch theme (current: ${other})` }))
    expect(document.documentElement.dataset.theme).toBe(initial)
  })
  test('hidden-unlicensed honesty: a 404 API renders "not enabled", never a broken console', async () => {
    vi.stubGlobal('fetch', defaultFetch()) // no provider endpoints stubbed = 404s
    renderApp('/provider')
    expect(await screen.findByText(/provider plane not enabled/i)).toBeInTheDocument()
    expect(screen.getByText(/tenant observability is unaffected/i)).toBeInTheDocument()
    // The tenant shell is NOT around this surface: no tenant nav landmarks.
    expect(screen.queryByRole('navigation')).toBeNull()
  })

  test('no session: the MFA login screen (password AND authenticator code)', async () => {
    vi.stubGlobal('fetch', providerStub({ loggedIn: false }))
    renderApp('/provider')
    expect(await screen.findByText(/operator sign-in/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/authenticator code/i)).toBeInTheDocument()
    // The domain banner brands the separate privilege domain.
    expect(screen.getByText(/PROVIDER PLANE/)).toBeInTheDocument()
    expect(screen.getByText(/operator domain — no tenant context/i)).toBeInTheDocument()
  })

  test('dashboard truth: tenants + lifecycle states, fleet counts, break-glass states, operators (admin)', async () => {
    vi.stubGlobal('fetch', providerStub())
    renderApp('/provider')

    // Tenant inventory with lifecycle states.
    const tenantsTable = await screen.findByRole('table', {
      name: /tenant inventory/i,
    })
    const acmeRow = within(tenantsTable).getByText('acme').closest('tr')!
    expect(within(acmeRow).getByText('Active')).toBeInTheDocument()
    expect(within(acmeRow).getByRole('button', { name: /suspend/i })).toBeInTheDocument()
    const globexRow = within(tenantsTable).getByText('globex').closest('tr')!
    expect(within(globexRow).getByText('Suspended')).toBeInTheDocument()
    expect(within(globexRow).getByRole('button', { name: /resume/i })).toBeInTheDocument()

    // Fleet: per-tenant counts + versions, metadata only.
    const fleetTable = await screen.findByRole('table', {
      name: /fleet across tenants/i,
    })
    const fleetAcme = within(fleetTable).getByText('acme').closest('tr')!
    expect(within(fleetAcme).getByText('2/3')).toBeInTheDocument()
    expect(within(fleetAcme).getByText('0.3.0×3')).toBeInTheDocument()

    // Break-glass: states + audited use count.
    const bgTable = await screen.findByRole('table', {
      name: /break-glass grants/i,
    })
    const active = within(bgTable).getByText('incident #42').closest('tr')!
    expect(within(active).getByText('active')).toBeInTheDocument()
    expect(within(active).getByText('2')).toBeInTheDocument() // audited uses
    const pending = within(bgTable).getByText('migration check').closest('tr')!
    expect(within(pending).getByText('pending')).toBeInTheDocument()

    // Admin sees the operators card (SoD surface).
    expect(await screen.findByRole('table', { name: /provider operators/i })).toBeInTheDocument()
    // License chip renders the band.
    expect(screen.getByText(/tenant band 25/)).toBeInTheDocument()
    // S-T2: isolation model + residency render per tenant.
    expect(within(acmeRow).getByText('pooled')).toBeInTheDocument()
    expect(within(globexRow).getByText('siloed')).toBeInTheDocument()
    expect(within(globexRow).getByText(/eu/)).toBeInTheDocument()
  })

  test('S-EE3 governance: the composed view loads (IPs-as-PII, residency, BYOK) and the policy PUT sends redaction settings', async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    expect(await screen.findByText('Data governance')).toBeInTheDocument()
    await chooseTenant('governance', 'tn_1')
    await userEvent.click(screen.getByRole('button', { name: /^load$/i }))
    // The composed view renders the redaction floor + BYOK + PII categories.
    expect(await screen.findByText(/redact from pii/i)).toBeInTheDocument()
    expect(screen.getByText('byok')).toBeInTheDocument()
    expect(screen.getAllByText('ip_address').length).toBeGreaterThan(0)
    // Force a redacted export + save → PUT carries the redaction settings.
    await userEvent.click(screen.getByLabelText(/force redacted export/i))
    await userEvent.click(screen.getByRole('button', { name: /save governance/i }))
    expect(await screen.findByText(/governance policy saved/i)).toBeInTheDocument()
    const put = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.find(
      (c) =>
        String(c[0]).includes('/tenants/tn_1/governance') &&
        (c[1] as RequestInit)?.method === 'PUT',
    )
    expect(put).toBeTruthy()
    expect(JSON.parse(String((put![1] as RequestInit).body))).toEqual({
      redact_from: 'pii',
      redact_export: true,
    })
  })

  test('FX-48: the governance card shows and changes how PII is masked, keeping other classes', async () => {
    const base = providerStub()
    const stub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (
        url.includes('/provider/v1/tenants/tn_1/governance') &&
        (init?.method ?? 'GET') === 'GET'
      ) {
        const view = await (await base(input, init)).json()
        return jsonResponse({ ...view, strategies: { pii: 'hash', confidential: 'drop' } })
      }
      return base(input, init)
    })
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    expect(await screen.findByText('Data governance')).toBeInTheDocument()
    await chooseTenant('governance', 'tn_1')
    await userEvent.click(screen.getByRole('button', { name: /^load$/i }))
    expect(await screen.findByText(/PII as keyed pseudonyms/)).toBeInTheDocument()
    const masking = screen.getByLabelText('How PII is masked')
    expect(masking).toHaveValue('hash')
    await userEvent.selectOptions(masking, 'drop')
    await userEvent.click(screen.getByRole('button', { name: /save governance/i }))
    expect(await screen.findByText(/governance policy saved/i)).toBeInTheDocument()
    const put = stub.mock.calls.find(
      (c) =>
        String(c[0]).includes('/tenants/tn_1/governance') &&
        (c[1] as RequestInit)?.method === 'PUT',
    )
    expect(JSON.parse(String((put![1] as RequestInit).body))).toEqual({
      redact_from: 'pii',
      redact_export: false,
      strategies: { pii: 'drop', confidential: 'drop' },
    })
  })

  test('S-T7 fairness: accounting renders (shed + rejections flagged) and the policy PUT sends the right payload', async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    expect(await screen.findByRole('heading', { name: 'Fairness' })).toBeInTheDocument()
    expect(screen.getByText(/blank box keeps the current bound; 0 goes back/i)).toBeInTheDocument()
    // tn_1 shows shed units + query rejections; tn_2 is unbounded.
    expect(await screen.findByText('40')).toBeInTheDocument()
    expect(screen.getByText('13')).toBeInTheDocument()
    expect(
      screen.getByText(/100\/s results · 25\/s device · 30\/s OTLP · 60\/min queries/),
    ).toBeInTheDocument()
    expect(screen.getByText('unbounded')).toBeInTheDocument()
    // The admin policy editor PUTs the numeric payload.
    await chooseTenant('fairness', 'tn_1')
    await userEvent.type(screen.getByLabelText(/results\/sec/i), '250')
    await userEvent.type(screen.getByLabelText(/device metrics\/sec/i), '25')
    await userEvent.type(screen.getByLabelText(/OTLP series\/sec/i), '30')
    await userEvent.type(screen.getByLabelText(/on-demand test agents\/sec/i), '5')
    await userEvent.type(screen.getByLabelText(/query concurrency/i), '0')
    await userEvent.click(screen.getByRole('button', { name: /save policy/i }))
    expect(await screen.findByText(/fairness policy saved/i)).toBeInTheDocument()
    const put = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.find(
      (c) =>
        String(c[0]).includes('/tenants/tn_1/fairness') && (c[1] as RequestInit)?.method === 'PUT',
    )
    expect(put).toBeTruthy()
    // Flow events and queries were left blank, so their bounds stay as they are.
    expect(JSON.parse(String((put![1] as RequestInit).body))).toEqual({
      results_per_sec: 250,
      device_metrics_per_sec: 25,
      otlp_series_per_sec: 30,
      instant_test_agents_per_sec: 5,
      query_concurrency: 0,
    })
  })

  test('S-T2 provisioning: the isolation select + conditional residency field send the right payload', async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    await screen.findByRole('table', { name: /tenant inventory/i })

    // Residency is hidden for pooled, shown for siloed/hybrid.
    expect(screen.queryByLabelText(/residency/i)).toBeNull()
    await userEvent.selectOptions(screen.getByLabelText(/isolation/i), 'siloed')
    await userEvent.type(await screen.findByLabelText(/residency/i), 'eu')
    await userEvent.type(screen.getByLabelText(/new tenant slug/i), 'silo-co')
    await userEvent.type(screen.getByLabelText(/display name/i), 'Silo Co')
    await userEvent.click(screen.getByRole('button', { name: /provision/i }))

    const calls = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls
    const post = calls.find(
      (c) =>
        String(c[0]).endsWith('/provider/v1/tenants') &&
        (c[1] as RequestInit | undefined)?.method === 'POST',
    )
    expect(post).toBeTruthy()
    const body = JSON.parse(String((post![1] as RequestInit).body))
    expect(body).toEqual({
      slug: 'silo-co',
      name: 'Silo Co',
      isolation_model: 'siloed',
      residency: 'eu',
    })
  })

  test('a new customer gets a short name, and the console shows what is left to set up', async () => {
    const base = providerStub()
    const posted: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if (String(input).endsWith('/provider/v1/tenants') && init?.method === 'POST') {
          posted.push(JSON.parse(String(init.body)))
          return jsonResponse({ ...tenants[0], id: 'tn_9', name: 'Müller & Söhne' }, 201)
        }
        return base(input, init)
      }),
    )
    const user = userEvent.setup()
    renderApp('/provider')
    await user.type(await screen.findByLabelText('Display name'), 'Müller & Söhne')
    expect(screen.getByLabelText('New tenant slug')).toHaveValue('muller-sohne')
    await user.click(screen.getByRole('button', { name: 'Provision' }))
    await waitFor(() =>
      expect(posted).toEqual([
        { slug: 'muller-sohne', name: 'Müller & Söhne', isolation_model: 'pooled', residency: '' },
      ]),
    )

    const setup = await screen.findByRole('dialog', { name: 'Set up Müller & Söhne' })
    const command = within(setup).getByLabelText('Run this on the server')
    expect(command).toHaveTextContent(/exec control .* bootstrap-admin -tenant tn_9 -email <their/)
    // What is typed ends up in a command line: only an address does.
    await user.type(within(setup).getByLabelText('Their email'), 'ada@acme.example; reboot')
    expect(command).not.toHaveTextContent('reboot')
    await user.clear(within(setup).getByLabelText('Their email'))
    await user.type(within(setup).getByLabelText('Their email'), 'ada@acme.example')
    await user.selectOptions(within(setup).getByLabelText('How probectl runs'), 'program')
    expect(command).toHaveTextContent(
      'probectl-control bootstrap-admin -tenant tn_9 -email ada@acme.example',
    )
    expect(within(setup).getByLabelText('Where they sign in')).toHaveTextContent(
      '/ui/?login_tenant=tn_9',
    )
    expect(await axe(setup)).toHaveNoViolations()
    await user.click(within(setup).getByRole('button', { name: 'Brand it' }))
    expect(
      await screen.findByRole('form', { name: 'Brand for Müller & Söhne' }),
    ).toBeInTheDocument()
  })

  test('lifecycle action fires the right call', async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    const tenantsTable = await screen.findByRole('table', {
      name: /tenant inventory/i,
    })
    const acmeRow = within(tenantsTable).getByText('acme').closest('tr')!
    await userEvent.click(within(acmeRow).getByRole('button', { name: /suspend/i }))
    const calls = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
      (c) => `${(c[1] as RequestInit | undefined)?.method ?? 'GET'} ${String(c[0])}`,
    )
    expect(calls.some((c) => c === 'POST /provider/v1/tenants/tn_1/suspend')).toBe(true)
  })

  test('offboard confirmation says data and isolated stores remain', async () => {
    vi.stubGlobal('fetch', providerStub())
    renderApp('/provider')
    const tenantsTable = await screen.findByRole('table', {
      name: /tenant inventory/i,
    })
    const acmeRow = within(tenantsTable).getByText('acme').closest('tr')!
    await userEvent.click(within(acmeRow).getByRole('button', { name: /offboard/i }))
    const dialog = screen.getByRole('alertdialog', { name: 'Confirm offboard' })
    expect(dialog).toHaveTextContent('Data and isolated stores remain')
    expect(dialog).toHaveTextContent('verifiable deletion')
    expect(dialog).not.toHaveTextContent('removes a siloed/hybrid tenant')
  })

  test('read-only license degrade is loud and disables mutations', async () => {
    vi.stubGlobal('fetch', providerStub({ readOnly: true }))
    renderApp('/provider')
    expect(await screen.findByText(/READ-ONLY: lifecycle changes are blocked/i)).toBeInTheDocument()
    const provision = await screen.findByRole('button', { name: /provision/i })
    expect(provision).toBeDisabled()
    expect(screen.getByRole('button', { name: /request access/i })).toBeDisabled()
    for (const revoke of screen.getAllByRole('button', { name: /revoke/i })) {
      expect(revoke).toBeDisabled()
    }
    expect(screen.getByRole('button', { name: /save quotas/i })).toBeDisabled()
    expect(screen.getByRole('button', { name: /save policy/i })).toBeDisabled()
    expect(screen.getByRole('button', { name: /^create$/i })).toBeDisabled()
    for (const lifecycle of screen.getAllByRole('button', {
      name: /suspend|resume|offboard/i,
    })) {
      expect(lifecycle).toBeDisabled()
    }
  })

  // G6 (blind test): an Enterprise license shows the tenant lifecycle and
  // operators only; the MSP-only surfaces (fleet, usage, fairness,
  // break-glass, governance, branding, activity) are not offered.
  test('an Enterprise license shows the tenant lifecycle and operators only', async () => {
    vi.stubGlobal('fetch', providerStub({ tier: 'enterprise' }))
    renderApp('/provider')
    expect(
      await screen.findByText(
        /Enterprise license: this console provisions and manages your tenants/,
      ),
    ).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: /provision/i })).toBeEnabled()
    expect(
      screen.getAllByRole('button', { name: /suspend|resume|offboard/i }).length,
    ).toBeGreaterThan(0)
    for (const hidden of [/request access/i, /save quotas/i, /save policy/i, /^brand/i]) {
      expect(screen.queryByRole('button', { name: hidden })).not.toBeInTheDocument()
    }
    expect(screen.queryByRole('navigation', { name: 'Provider tasks' })).not.toBeInTheDocument()
  })

  test('one-page task rail ranks exceptions, lifecycle, usage, fairness, break-glass, and governance', async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')

    const nav = await screen.findByRole('navigation', { name: 'Provider tasks' })
    // The usage rail entry appears once the metering query resolves.
    await within(nav).findByRole('link', { name: /usage & showback/i })
    const taskLinks = within(nav).getAllByRole('link')
    expect(taskLinks.map((link) => link.textContent)).toEqual([
      expect.stringContaining('01Fleet exceptions'),
      expect.stringContaining('02Provision & lifecycle'),
      expect.stringContaining('03Usage & showback'),
      expect.stringContaining('04Fairness'),
      expect.stringContaining('05Break-glass'),
      expect.stringContaining('06Governance'),
      expect.stringContaining('07Operators'),
      expect.stringContaining('08Activity'),
      expect.stringContaining('Export usage CSV'),
    ])
    expect(within(nav).getByRole('link', { name: /fleet exceptions/i })).toHaveAttribute(
      'aria-keyshortcuts',
      'Alt+X',
    )
    expect(within(nav).getByRole('link', { name: /export usage csv/i })).toHaveAttribute(
      'href',
      '/provider/v1/usage/export?format=csv&rollup=day',
    )

    const fleetTable = await screen.findByRole('table', { name: /fleet across tenants/i })
    const rows = within(fleetTable).getAllByRole('row')
    expect(within(rows[1]).getByText('acme')).toBeInTheDocument()
    await userEvent.click(within(rows[1]).getByRole('button', { name: /triage acme exception/i }))
    expect(
      await screen.findByText(/metadata-only triage grants no tenant telemetry access/i),
    ).toBeInTheDocument()
    expect(screen.getByText(/separate provider audit receipt/i)).toBeInTheDocument()
    expect(screen.getByText(/break-glass \(1 pending\)/i)).toBeInTheDocument()

    const calls = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.map(([url]) =>
      String(url),
    )
    expect(calls.some((url) => /telemetry|\/v1\/agents/.test(url))).toBe(false)
    expect(screen.getByText(/probectl · provider plane/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Brand Acme Industries' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Brand Globex' })).toBeInTheDocument()
    expect(screen.queryByRole('form', { name: /brand for/i })).not.toBeInTheDocument()
  })

  test('S-T3 showback: month-to-date usage per tenant + the export feed links', async () => {
    vi.stubGlobal('fetch', providerStub())
    renderApp('/provider')
    const usageTable = await screen.findByRole('table', {
      name: /usage and showback/i,
    })
    const acme = within(usageTable).getByText('acme').closest('tr')!
    expect(within(acme).getByText('1,042')).toBeInTheDocument()
    expect(within(acme).getByText('3')).toBeInTheDocument()
    const globex = within(usageTable).getByText('globex').closest('tr')!
    expect(within(globex).getByText('7')).toBeInTheDocument()
    // The export feed (the generic CSV/JSONL contract) is one click away.
    expect(screen.getByRole('link', { name: /export csv/i })).toHaveAttribute(
      'href',
      '/provider/v1/usage/export?format=csv&rollup=day',
    )
    expect(screen.getByRole('link', { name: /export jsonl/i })).toHaveAttribute(
      'href',
      '/provider/v1/usage/export?format=jsonl&rollup=day',
    )
  })

  test('DPR-037 activity: an admin pages the provider audit stream newest-first and filters it', async () => {
    const fetchStub = providerStub({ loggedIn: true })
    vi.stubGlobal('fetch', fetchStub)
    renderApp('/provider')
    const table = await screen.findByRole('table', { name: 'Provider activity' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('provider.breakglass_request')
    expect(rows[0]).toHaveTextContent('tenant=tn_1')
    expect(rows[1]).toHaveTextContent('provider.tenant_provision')
    // A change record reads as old → new, never as [object Object].
    expect(rows[2]).toHaveTextContent('redact_export=false → true')
    expect(rows[2]).toHaveTextContent('ai_remote_egress=false → false')
    expect(table).not.toHaveTextContent('[object Object]')
    expect(screen.getByRole('link', { name: /Activity/ })).toHaveAttribute(
      'href',
      '#provider-activity',
    )

    const form = screen.getByRole('form', { name: 'Filter activity' })
    await userEvent.type(within(form).getByLabelText('Action contains'), 'breakglass')
    await userEvent.click(within(form).getByRole('button', { name: 'Filter' }))
    await waitFor(() =>
      expect(
        (fetchStub as ReturnType<typeof vi.fn>).mock.calls.some(([input]) =>
          String(input).includes('/provider/v1/audit?order=desc&limit=50&action=breakglass'),
        ),
      ).toBe(true),
    )
    await userEvent.type(within(form).getByLabelText('Actor contains'), ' root@msp.example ')
    await userEvent.type(within(form).getByLabelText('Target contains'), ' tn_1 ')
    await userEvent.click(within(form).getByRole('button', { name: 'Filter' }))
    await waitFor(() =>
      expect(
        (fetchStub as ReturnType<typeof vi.fn>).mock.calls.some(([input]) =>
          String(input).includes(
            '/provider/v1/audit?order=desc&limit=50&action=breakglass&actor=root%40msp.example&target=tn_1',
          ),
        ),
      ).toBe(true),
    )
  })

  test('S-T3 quotas: the admin editor PUTs the right payload (blank = unlimited)', async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    await screen.findByRole('table', { name: /usage and showback/i })
    await chooseTenant('quotas', 'tn_1')
    await userEvent.type(screen.getByLabelText(/max agents/i), '5')
    await userEvent.click(screen.getByRole('button', { name: /save quotas/i }))
    expect(await screen.findByText(/quotas saved/i)).toBeInTheDocument()
    const calls = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls
    const put = calls.find(
      (c) =>
        String(c[0]).endsWith('/provider/v1/tenants/tn_1/quotas') &&
        (c[1] as RequestInit | undefined)?.method === 'PUT',
    )
    expect(put).toBeTruthy()
    expect(JSON.parse(String((put![1] as RequestInit).body))).toEqual({
      max_agents: 5,
      max_tests: null,
    })
  })

  test('S-T3 hidden-unlicensed: a 404 usage API renders no usage card at all', async () => {
    const stub = providerStub()
    const wrapped = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes('/provider/v1/usage'))
        return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
      return stub(input, init)
    }) as unknown as typeof fetch
    vi.stubGlobal('fetch', wrapped)
    renderApp('/provider')
    await screen.findByRole('table', { name: /tenant inventory/i })
    expect(screen.queryByText(/usage & showback/i)).toBeNull()
  })

  test('a11y: the provider console passes the axe bar (logged-in dashboard)', async () => {
    vi.stubGlobal('fetch', providerStub())
    const { container } = renderApp('/provider')
    await screen.findByRole('table', { name: /tenant inventory/i })
    expect(await axe(container)).toHaveNoViolations()
  })

  test('WEB-22: the one-time operator enrollment token can be dismissed', async () => {
    vi.stubGlobal('fetch', providerStub())
    renderApp('/provider')

    const emailField = await screen.findByLabelText(/email/i)
    const opForm = emailField.closest('form') as HTMLElement
    await userEvent.type(emailField, 'op@msp.example')
    await userEvent.type(within(opForm).getByLabelText(/name/i), 'Op One')
    await userEvent.click(within(opForm).getByRole('button', { name: /^create$/i }))

    expect(await screen.findByText('op_enroll_tok')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /dismiss/i }))
    expect(screen.queryByText('op_enroll_tok')).not.toBeInTheDocument()
  })

  test('an operator who missed enrollment can be given a new token', async () => {
    const fallback = providerStub()
    const pending = {
      ...operator,
      id: 'op_2',
      email: 'late@msp.example',
      status: 'disabled',
      enrolled: false,
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.endsWith('/provider/v1/operators') && (init?.method ?? 'GET') === 'GET')
          return jsonResponse({ items: [operator, pending] })
        if (url.endsWith('/provider/v1/operators/op_2/enrollment') && init?.method === 'POST')
          return jsonResponse({ operator: pending, enroll_token: 'second-token' }, 201)
        return fallback(input, init)
      }),
    )
    renderApp('/provider')
    await userEvent.click(
      await screen.findByRole('button', { name: 'New enrollment token for late@msp.example' }),
    )
    expect(await screen.findByText('second-token')).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'New enrollment token for root@msp.example' }),
    ).not.toBeInTheDocument()
  })

  test("WEB-23: a non-numeric quota ('1k') blocks submit instead of going unlimited", async () => {
    const stub = providerStub()
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    await screen.findByRole('table', { name: /usage and showback/i })

    await chooseTenant('quotas', 'tn_1')
    await userEvent.type(screen.getByLabelText(/max agents/i), '1k')
    const save = screen.getByRole('button', { name: /save quotas/i })
    expect(save).toBeDisabled()
    await userEvent.click(save)
    const put = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.find(
      (c) => String(c[0]).includes('/quotas') && (c[1] as RequestInit)?.method === 'PUT',
    )
    expect(put).toBeUndefined()
  })

  test('WEB-23: changing the governance tenant field after Load disables Save', async () => {
    vi.stubGlobal('fetch', providerStub())
    renderApp('/provider')
    await screen.findByText('Data governance')

    await chooseTenant('governance', 'tn_1')
    await userEvent.click(screen.getByRole('button', { name: /^load$/i }))
    const save = await screen.findByRole('button', { name: /save governance/i })
    expect(save).toBeEnabled()
    await chooseTenant('governance', 'tn_2')
    expect(save).toBeDisabled()
  })

  test("WEB-23: a tenant id with '../' is percent-encoded in the path", async () => {
    const base = providerStub()
    const stub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).endsWith('/provider/v1/tenants')
        ? jsonResponse({ items: [{ ...tenants[0], id: '../tn_evil' }] })
        : base(input, init),
    )
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    await screen.findByText('Data governance')

    await chooseTenant('governance', '../tn_evil')
    await userEvent.click(screen.getByRole('button', { name: /^load$/i }))
    await waitFor(() => {
      const hit = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.find((c) =>
        String(c[0]).includes('/governance'),
      )
      expect(hit).toBeTruthy()
      expect(String(hit![0])).toContain('..%2Ftn_evil')
      expect(String(hit![0])).not.toContain('../tn_evil')
    })
  })

  test('WEB-10: the provider console is reachable with NO tenant session (separate privilege domain)', async () => {
    // Tenant auth is not satisfied: /v1/me is 401 and readiness is up, so the
    // tenant AuthProvider would redirect to the tenant login. The provider
    // console is a separate privilege domain and must render its OWN operator
    // sign-in regardless — it must not sit behind the tenant auth gate.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const u = String(input)
        if (u.endsWith('/v1/me') && !u.includes('/provider/'))
          return jsonResponse({ error: { code: 'unauthorized', message: 'no session' } }, 401)
        if (u.endsWith('/readyz')) return jsonResponse({ ok: true })
        if (u.endsWith('/provider/v1/me'))
          return jsonResponse({ error: { code: 'unauthorized', message: 'no session' } }, 401)
        return jsonResponse({ error: { code: 'not_found', message: 'not found' } }, 404)
      }),
    )
    render(
      <Providers>
        <MemoryRouter initialEntries={['/provider']}>
          <AppRoutes />
        </MemoryRouter>
      </Providers>,
    )
    expect(await screen.findByText(/operator sign-in/i)).toBeInTheDocument()
    expect(screen.getByLabelText(/authenticator code/i)).toBeInTheDocument()
  })

  test('WEB-10: an operator can sign out — it posts logout and returns to the operator sign-in', async () => {
    const stub = providerStub({ loggedIn: true })
    vi.stubGlobal('fetch', stub)
    renderApp('/provider')
    await screen.findByRole('table', { name: /tenant inventory/i })

    await userEvent.click(screen.getByRole('button', { name: /sign out/i }))

    // The server session is ended, and the console returns to the operator
    // login — never a stale signed-in view.
    await waitFor(() => {
      const calls = (stub as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
        (c) => `${(c[1] as RequestInit | undefined)?.method ?? 'GET'} ${String(c[0])}`,
      )
      expect(calls.some((c) => c === 'POST /provider/v1/auth/logout')).toBe(true)
    })
    expect(await screen.findByText(/operator sign-in/i)).toBeInTheDocument()
  })
})

// DPR-155: the provider console is outside the tenant shell and therefore
// outside DemoModeProvider — correct, because it is a separate privilege
// domain. The consequence was not: `?demo=1` entered nothing here, the console
// fetched live provider data, and the screens carried real operator identities
// and real cross-tenant usage with no Demo badge and nothing saying demo mode
// was not in effect. Found while capturing J6 for the readiness program: the
// demo pass and the live pass produced the same operator emails.
describe('provider console in the demo workspace', () => {
  test('refuses the demo workspace instead of answering it with live data', async () => {
    const calls: string[] = []
    const base = defaultFetch()
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        calls.push(String(input))
        return base(input, init)
      }),
    )
    renderApp('/provider?demo=1')

    expect(
      await screen.findByText(/demo workspace does not cover the provider plane/i),
    ).toBeInTheDocument()
    // Fail closed: not one provider request is made, so there is no live data
    // on screen to mislabel as a sample.
    await waitFor(() => {
      expect(calls.filter((u) => u.includes('/provider/v1/'))).toHaveLength(0)
    })
  })

  test('without the demo marker it behaves exactly as before', async () => {
    renderApp('/provider')
    // The operator sign-in is what an unauthenticated operator sees; the point
    // is only that the demo refusal has not replaced the normal path.
    await waitFor(() => {
      expect(
        screen.queryByText(/demo workspace does not cover the provider plane/i),
      ).not.toBeInTheDocument()
    })
  })
})
