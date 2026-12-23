// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { Providers } from '../App'
import { AuthContext } from '../auth/AuthProvider'
import { TimeProvider } from '../time/TimeProvider'
import { SamlCard } from '../routes/admin/SamlCard'
import { defaultFetch, jsonResponse, pathOf } from './fetchStub'

afterEach(() => vi.unstubAllGlobals())

const TENANT = '00000000-0000-0000-0000-000000000001'
const sp = {
  base_url: 'https://probectl.test',
  base_url_fixed: true,
  sp_path: `/auth/saml/${TENANT}`,
  sp_entity_id: `https://probectl.test/auth/saml/${TENANT}/metadata`,
  acs_url: `https://probectl.test/auth/saml/${TENANT}/acs`,
  login_url: `https://probectl.test/auth/saml/${TENANT}/login`,
}
const metadata = '<EntityDescriptor entityID="https://idp.example/metadata">…</EntityDescriptor>'

function renderCard(permissions: string[]) {
  render(
    <Providers>
      <AuthContext.Provider
        value={{
          tenant: { id: TENANT, name: 'Acme', slug: 'acme' },
          tenants: [],
          user: { id: 'admin', email: 'admin@acme.example', name: 'Admin' },
          permissions,
          switchTenant: () => {},
          signOut: () => {},
        }}
      >
        <TimeProvider>
          <SamlCard />
        </TimeProvider>
      </AuthContext.Provider>
    </Providers>,
  )
}

test('an admin sees what to register, pastes IdP metadata and turns SAML on', async () => {
  const fallback = defaultFetch()
  let current: Record<string, unknown> = { configured: false, enabled: false, ...sp }
  const puts: unknown[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const path = pathOf(input)
    if (path === '/v1/identity/saml' && (init?.method ?? 'GET') === 'GET')
      return Promise.resolve(jsonResponse(current))
    if (path === '/v1/identity/saml' && init?.method === 'PUT') {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>
      puts.push(body)
      if (!String(body.idp_metadata_xml).includes('EntityDescriptor'))
        return Promise.resolve(
          jsonResponse(
            {
              error: { code: 'validation', message: 'IdP metadata is not a SAML EntityDescriptor' },
            },
            422,
          ),
        )
      current = {
        ...current,
        configured: true,
        enabled: true,
        idp_entity_id: 'https://idp.example/metadata',
        idp_metadata_xml: body.idp_metadata_xml,
        updated_at: '2026-12-17T10:00:00Z',
      }
      return Promise.resolve(jsonResponse(current))
    }
    return fallback(input, init)
  })
  renderCard(['directory.read', 'directory.write'])

  const register = await screen.findByRole('region', { name: 'Register at your identity provider' })
  expect(within(register).getByText(sp.sp_entity_id)).toBeInTheDocument()
  expect(within(register).getByText(sp.acs_url)).toBeInTheDocument()

  const box = screen.getByLabelText('Identity provider metadata (XML)')
  await userEvent.type(box, 'not saml')
  await userEvent.click(screen.getByRole('button', { name: 'Save SAML settings' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('not a SAML EntityDescriptor')

  await userEvent.clear(box)
  await userEvent.click(box)
  await userEvent.paste(metadata)
  await userEvent.type(screen.getByLabelText('Email attribute (optional)'), 'mail')
  await userEvent.click(screen.getByRole('button', { name: 'Save SAML settings' }))
  await waitFor(() => expect(puts).toHaveLength(2))
  expect(puts[1]).toEqual({
    idp_metadata_xml: metadata,
    email_attribute: 'mail',
    name_attribute: '',
    enabled: true,
  })
  expect(await screen.findByText('https://idp.example/metadata')).toBeInTheDocument()
  expect(screen.getByText('On')).toBeInTheDocument()
})

test('without an address from the operator, the admin gives it here', async () => {
  const fallback = defaultFetch()
  const path = `/auth/saml/${TENANT}`
  const puts: Record<string, unknown>[] = []
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) !== '/v1/identity/saml') return fallback(input, init)
    if (init?.method !== 'PUT')
      return Promise.resolve(jsonResponse({ configured: false, enabled: false, sp_path: path }))
    const body = JSON.parse(String(init.body)) as Record<string, unknown>
    puts.push(body)
    return Promise.resolve(
      jsonResponse({
        ...body,
        configured: true,
        idp_entity_id: 'https://idp.example/metadata',
        sp_path: path,
        sp_entity_id: `${String(body.base_url)}${path}/metadata`,
        updated_at: '2026-12-23T10:00:00Z',
      }),
    )
  })
  renderCard(['directory.read', 'directory.write'])
  // It starts with the address of the console itself, and says when others cannot use that.
  const address = await screen.findByLabelText('Address people sign in at')
  expect(address).toHaveValue(window.location.origin)
  expect(screen.getByText(/works only on this computer/)).toBeInTheDocument()
  await userEvent.clear(address)
  await userEvent.type(address, 'https://probectl.acme.example/')
  const entity = `https://probectl.acme.example${path}/metadata`
  expect(screen.getByLabelText('Entity ID (audience)')).toHaveTextContent(entity)
  expect(screen.getByLabelText('Assertion consumer service URL (HTTP POST)')).toHaveTextContent(
    `https://probectl.acme.example${path}/acs`,
  )
  // Nothing serves the file before the address is saved.
  expect(screen.queryByRole('link', { name: 'Open these as a metadata file' })).toBeNull()
  await userEvent.click(screen.getByLabelText('Identity provider metadata (XML)'))
  await userEvent.paste(metadata)
  await userEvent.click(screen.getByRole('button', { name: 'Save SAML settings' }))
  await waitFor(() => expect(puts).toHaveLength(1))
  expect(puts[0]).toMatchObject({ base_url: 'https://probectl.acme.example', enabled: true })
  expect(
    await screen.findByRole('link', { name: 'Open these as a metadata file' }),
  ).toHaveAttribute('href', entity)
})

test('a reader without directory.write cannot change SAML', async () => {
  const fallback = defaultFetch()
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    if (pathOf(input) === '/v1/identity/saml')
      return Promise.resolve(jsonResponse({ configured: false, enabled: false }))
    return fallback(input, init)
  })
  renderCard(['directory.read'])
  expect(await screen.findByLabelText('Address people sign in at')).toBeDisabled()
  expect(screen.getByLabelText('Identity provider metadata (XML)')).toBeDisabled()
  expect(screen.queryByRole('button', { name: 'Save SAML settings' })).toBeNull()
})
