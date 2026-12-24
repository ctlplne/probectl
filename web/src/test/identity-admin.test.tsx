// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { describe, expect, test, vi } from 'vitest'
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { axe } from 'jest-axe'
import { renderApp } from './renderApp'
import { assertNoDoublePrefix, defaultFetch, jsonResponse, pathOf } from './fetchStub'

function identityFetch(capture: {
  idpBody?: unknown
  tokenBody?: unknown
  policyBody?: unknown
  revoked?: string
  deleted?: string
}) {
  const base = defaultFetch()
  let tokens: Record<string, unknown>[] = [
    {
      id: 'scim-1',
      tenant_id: '00000000-0000-0000-0000-000000000001',
      name: 'okta',
      created_at: '2026-06-01T00:00:00Z',
    },
  ]
  let policies: Record<string, unknown>[] = [
    {
      id: 'pol-1',
      name: 'contractor write guard',
      effect: 'deny',
      permission: 'test.write',
      subject: { department: 'contractor' },
      priority: 10,
      enabled: true,
    },
  ]
  let idpSettings = {
    source: 'environment',
    configured: true,
    valid: true,
    issuer: 'https://env-idp.example',
    client_id: 'probectl-env',
    client_secret_configured: true,
    redirect_url: 'https://probectl.example/auth/callback',
    scopes: ['openid', 'email', 'profile'],
    enabled: true,
    flags: {},
  }

  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    assertNoDoublePrefix(input)
    const path = pathOf(input)
    const method = init?.method ?? 'GET'
    if (path === '/v1/identity/settings' && method === 'GET') return jsonResponse(idpSettings)
    if (path === '/v1/identity/settings' && method === 'PUT') {
      capture.idpBody = JSON.parse(String(init!.body))
      idpSettings = {
        ...idpSettings,
        ...(capture.idpBody as typeof idpSettings),
        source: 'tenant',
        configured: true,
        valid: true,
        client_secret_configured: true,
      }
      return jsonResponse(idpSettings)
    }
    if (path === '/v1/directory/scim-tokens' && method === 'GET')
      return jsonResponse({ items: tokens })
    if (path === '/v1/directory/scim-tokens' && method === 'POST') {
      capture.tokenBody = JSON.parse(String(init!.body))
      tokens = [
        {
          id: 'scim-2',
          tenant_id: '00000000-0000-0000-0000-000000000001',
          name: (capture.tokenBody as { name: string }).name,
          created_at: '2026-06-02T00:00:00Z',
        },
        ...tokens,
      ]
      return jsonResponse({ id: 'scim-2', name: 'entra', token: 'plain-scim-token' }, 201)
    }
    if (path === '/v1/directory/scim-tokens/scim-1' && method === 'DELETE') {
      capture.revoked = 'scim-1'
      tokens = tokens.map((t) =>
        t.id === 'scim-1' ? { ...t, revoked_at: '2026-06-03T00:00:00Z' } : t,
      )
      return jsonResponse(undefined, 204)
    }
    if (path === '/v1/abac/policies' && method === 'GET') return jsonResponse({ items: policies })
    if (path === '/v1/abac/policies' && method === 'POST') {
      capture.policyBody = JSON.parse(String(init!.body))
      policies = [{ id: 'pol-2', ...(capture.policyBody as object) }, ...policies]
      return jsonResponse({ id: 'pol-2', ...(capture.policyBody as object) }, 201)
    }
    if (path === '/v1/abac/policies/pol-1' && method === 'DELETE') {
      capture.deleted = 'pol-1'
      policies = policies.filter((p) => p.id !== 'pol-1')
      return jsonResponse(undefined, 204)
    }
    return base(input, init)
  }) as unknown as typeof fetch
}

describe('Admin identity surface', () => {
  // TQ-12: these were one 15-interaction mega-test. Under the full parallel
  // vitest run it occasionally blew the per-test timeout mid-flight, and a
  // timed-out test does not finish its React unmount — so the NEXT test found
  // two identity cards in the DOM ("Found multiple elements with the text:
  // contractor write guard"). Splitting it per surface keeps every test short
  // (afterEach cleanup runs cleanly between them), and the capture assertions
  // wait for the stubbed request to land instead of reading it on wall-clock
  // faith.
  type IdentityCapture = {
    idpBody?: unknown
    tokenBody?: unknown
    policyBody?: unknown
    revoked?: string
    deleted?: string
  }
  async function openAdmin(capture: IdentityCapture = {}): Promise<IdentityCapture> {
    vi.stubGlobal('fetch', identityFetch(capture))
    renderApp('/admin?section=identity', {
      me: { permissions: ['directory.read', 'directory.write'] },
    })
    expect(
      await screen.findByRole('heading', { name: 'Directory sync (SCIM)' }),
    ).toBeInTheDocument()
    return capture
  }

  test('lists the read-only SCIM identity surfaces', async () => {
    await openAdmin()
    const surfaces = screen.getByRole('table', { name: /identity surfaces/i })
    expect(within(surfaces).getByText('/scim/v2/Users')).toBeInTheDocument()
    expect(within(surfaces).getByText('/scim/v2/Groups')).toBeInTheDocument()
  })

  test('SCIM surface status follows active token metadata', async () => {
    await openAdmin()
    const surfaces = screen.getByRole('table', { name: /identity surfaces/i })
    expect(await within(surfaces).findAllByText('SCIM token configured')).toHaveLength(2)
    const row = (await screen.findByText('okta')).closest('tr')!
    await userEvent.click(within(row).getByRole('button', { name: /revoke/i }))
    await userEvent.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: /revoke token/i }),
    )
    expect(await within(surfaces).findAllByText('Needs SCIM token')).toHaveLength(2)
  })

  test.each(['loading', 'error', 'empty'] as const)(
    'SCIM surface status is honest when metadata is %s',
    async (state) => {
      const base = identityFetch({})
      vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/directory/scim-tokens') {
          if (state === 'loading') return new Promise<Response>(() => {})
          if (state === 'error')
            return jsonResponse({ error: { code: 'unavailable', message: 'unavailable' } }, 503)
          return jsonResponse({ items: [] })
        }
        return base(input, init)
      })
      renderApp('/admin?section=identity', {
        me: { permissions: ['directory.read', 'directory.write'] },
      })
      const surfaces = await screen.findByRole('table', { name: /identity surfaces/i })
      const label =
        state === 'loading'
          ? 'Checking SCIM tokens'
          : state === 'error'
            ? 'SCIM token status unavailable'
            : 'Needs SCIM token'
      expect(await within(surfaces).findAllByText(label, {}, { timeout: 3_000 })).toHaveLength(2)
      expect(within(surfaces).queryByText('SCIM token configured')).not.toBeInTheDocument()
    },
  )

  test('saves tenant OIDC settings through the session-backed API', async () => {
    const capture = await openAdmin()
    const issuer = await screen.findByLabelText(/oidc issuer/i)
    // The whole server's login is named, not filled in as if it were this tenant's.
    expect(issuer).toHaveValue('')
    expect(issuer).toHaveAccessibleDescription(/sign in through https:\/\/env-idp\.example/i)
    await userEvent.type(issuer, 'https://tenant-idp.example')
    await userEvent.type(screen.getByLabelText(/oidc client id/i), 'probectl-tenant')
    await userEvent.type(screen.getByLabelText(/oidc client secret/i), 'tenant-secret')
    await userEvent.click(screen.getByRole('button', { name: /save oidc settings/i }))
    expect(await screen.findByText(/tenant oidc settings saved/i)).toBeInTheDocument()
    await waitFor(() =>
      expect(capture.idpBody).toMatchObject({
        issuer: 'https://tenant-idp.example',
        client_id: 'probectl-tenant',
        client_secret: 'tenant-secret',
        redirect_url: 'https://probectl.example/auth/callback',
        scopes: ['openid', 'email', 'profile'],
        enabled: true,
      }),
    )
  })

  test('creates and revokes a SCIM token through the session-backed API', async () => {
    const capture = await openAdmin()
    await userEvent.clear(screen.getByLabelText(/scim token name/i))
    await userEvent.type(screen.getByLabelText(/scim token name/i), 'entra')
    fireEvent.change(screen.getByLabelText(/scim token expiry/i), {
      target: { value: '2030-01-02T03:04' },
    })
    await userEvent.click(screen.getByRole('button', { name: /create scim token/i }))
    expect(await screen.findByText(/plain-scim-token/i)).toBeInTheDocument()
    await waitFor(() =>
      expect(capture.tokenBody).toEqual({
        name: 'entra',
        expires_at: '2030-01-02T03:04:00.000Z',
        roles: ['viewer', 'editor'],
      }),
    )

    const oktaRow = (await screen.findByText('okta')).closest('tr')
    expect(oktaRow).not.toBeNull()
    await userEvent.click(within(oktaRow!).getByRole('button', { name: /revoke/i }))
    // WEB-21/G8: the row only opens the gate; the revoke fires from the dialog.
    await userEvent.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: /revoke token/i }),
    )
    await waitFor(() => expect(capture.revoked).toBe('scim-1'))
  })

  test('a SCIM token reaches Administrator only when asked to', async () => {
    const capture = await openAdmin()
    const reach = screen.getByLabelText(/scim token manages/i)
    expect(reach).toHaveAccessibleDescription(/cannot change anyone who holds another role/i)
    await userEvent.selectOptions(reach, 'most')
    const create = screen.getByRole('button', { name: /create scim token/i })
    await waitFor(() => expect(create).toBeEnabled())
    await userEvent.click(create)
    await waitFor(() => expect(capture.tokenBody).toBeDefined())
    const { roles } = capture.tokenBody as { roles: string[] }
    expect(roles).toContain('viewer')
    expect(roles).not.toContain('admin')

    capture.tokenBody = undefined
    await userEvent.selectOptions(reach, 'all')
    await userEvent.click(create)
    await waitFor(() => expect(capture.tokenBody).toEqual({ name: 'okta' }))

    const table = screen.getByRole('table', { name: /scim bearer tokens/i })
    expect(within(table).getAllByText('Every role').length).toBeGreaterThan(0)
  })

  test('refuses a past SCIM expiry before sending a create request', async () => {
    const capture = await openAdmin()
    fireEvent.change(screen.getByLabelText(/scim token expiry/i), {
      target: { value: '2020-01-02T03:04' },
    })
    await userEvent.click(screen.getByRole('button', { name: /create scim token/i }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/expiry must be a future/i)
    expect(capture.tokenBody).toBeUndefined()
  })

  test('creates and deletes an ABAC policy through the session-backed API', async () => {
    const capture = await openAdmin()
    // The form shows examples but holds none of them: a click on an untouched form does nothing.
    expect(screen.getByRole('button', { name: /create abac policy/i })).toBeDisabled()
    await userEvent.type(screen.getByLabelText(/policy name/i), 'payment contractor guard')
    await userEvent.type(screen.getByLabelText('Permission'), 'test.write')
    await userEvent.type(screen.getByLabelText(/subject attributes/i), 'department=contractor')
    await userEvent.type(screen.getByLabelText(/resource attributes/i), 'org=payments')
    await userEvent.click(screen.getByRole('button', { name: /create abac policy/i }))
    await waitFor(() =>
      expect(capture.policyBody).toMatchObject({
        name: 'payment contractor guard',
        effect: 'deny',
        permission: 'test.write',
        subject: { department: 'contractor' },
        resource: { org: 'payments' },
        priority: 10,
        enabled: true,
      }),
    )

    const originalPolicyRow = (await screen.findByText('contractor write guard')).closest('tr')
    expect(originalPolicyRow).not.toBeNull()
    await userEvent.click(within(originalPolicyRow!).getByRole('button', { name: /delete/i }))
    await userEvent.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: /delete policy/i }),
    )
    await waitFor(() => expect(capture.deleted).toBe('pol-1'))
  })

  test('failed ABAC-policy deletion stays visible as an accessible error', async () => {
    const base = identityFetch({})
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        if (pathOf(input) === '/v1/abac/policies/pol-1' && (init?.method ?? 'GET') === 'DELETE') {
          return Promise.resolve(
            jsonResponse(
              { error: { code: 'unavailable', message: 'policy store unavailable' } },
              500,
            ),
          )
        }
        return base(input, init)
      }),
    )
    renderApp('/admin?section=identity', {
      me: { permissions: ['directory.read', 'directory.write'] },
    })

    const originalPolicyRow = (await screen.findByText('contractor write guard')).closest('tr')
    expect(originalPolicyRow).not.toBeNull()
    await userEvent.click(within(originalPolicyRow!).getByRole('button', { name: /delete/i }))
    await userEvent.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: /delete policy/i }),
    )

    expect(await screen.findByRole('alert')).toHaveTextContent(/policy store unavailable/i)
    expect(screen.getByText('contractor write guard')).toBeInTheDocument()
  })

  test('a11y: the identity cards have no axe violations', async () => {
    vi.stubGlobal('fetch', identityFetch({}))
    const { container } = renderApp('/admin?section=identity', {
      me: { permissions: ['directory.read', 'directory.write'] },
    })
    await screen.findByRole('heading', { name: 'Directory sync (SCIM)' })
    // TQ-12: scan only once the async-loaded surfaces have settled. The card's
    // SCIM-token and ABAC-policy tables arrive on separate fetches; running axe
    // on a half-populated card trips a transient violation under the full
    // parallel run (it passed 19/20 before this wait). Waiting for a row from
    // each table pins a fully-rendered, deterministic DOM.
    await screen.findByText('okta')
    await screen.findByText('contractor write guard')
    expect(await axe(container)).toHaveNoViolations()
  })

  test('WEB-22: the one-time SCIM token can be dismissed and leaves the DOM', async () => {
    vi.stubGlobal('fetch', identityFetch({}))
    renderApp('/admin?section=identity', {
      me: { permissions: ['directory.read', 'directory.write'] },
    })

    await userEvent.clear(await screen.findByLabelText(/scim token name/i))
    await userEvent.type(screen.getByLabelText(/scim token name/i), 'entra')
    await userEvent.click(screen.getByRole('button', { name: /create scim token/i }))
    expect(await screen.findByText(/plain-scim-token/i)).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: /dismiss/i }))
    expect(screen.queryByText(/plain-scim-token/i)).not.toBeInTheDocument()
  })
})

test('a directory viewer can inspect identity but cannot submit or confirm mutations', async () => {
  const capture = {}
  const backend = identityFetch(capture)
  vi.stubGlobal('fetch', backend)
  renderApp('/admin?section=identity', { me: { permissions: ['directory.read'] } })
  expect(await screen.findByText(/takes the directory\.write permission/)).toBeInTheDocument()
  const tokenTable = await screen.findByRole('table', { name: 'SCIM bearer tokens' })
  expect(await within(tokenTable).findByText('okta')).toBeInTheDocument()
  for (const name of ['Save OIDC settings', 'Grant', 'Create SCIM token', 'Create ABAC policy']) {
    expect(screen.getByRole('button', { name })).toBeDisabled()
  }
  expect(within(tokenTable).getByRole('button', { name: 'Revoke' })).toBeDisabled()
  const policies = await screen.findByRole('table', { name: 'ABAC policies' })
  expect(within(policies).getByRole('button', { name: 'Delete' })).toBeDisabled()
  const user = userEvent.setup()
  await user.click(screen.getByRole('button', { name: 'Create SCIM token' }))
  await user.type(screen.getByLabelText('SCIM token name'), '{Enter}')
  expect(capture).toEqual({})
  expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
})
