// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './client'

/** A tenant's SAML 2.0 identity provider (blind test G2). */
export interface TenantSAMLSettings {
  configured: boolean
  enabled: boolean
  idp_entity_id?: string
  idp_metadata_xml?: string
  email_attribute?: string
  name_attribute?: string
  updated_at?: string
  /** The address people sign in at; empty until somebody gives it. */
  base_url?: string
  /** The operator, or the tenant's own domain, decides the address. */
  base_url_fixed: boolean
  /** This tenant's part of every address below: they all start with base_url and this. */
  sp_path: string
  /** What the IdP admin registers for this tenant. */
  sp_entity_id?: string
  acs_url?: string
  login_url?: string
  /** Why the addresses above are missing. */
  unavailable?: string
}

export interface TenantSAMLSettingsInput {
  idp_metadata_xml: string
  email_attribute?: string
  name_attribute?: string
  enabled?: boolean
  base_url?: string
}

const key = ['identity', 'saml']

export function useTenantSAMLSettings(enabled = true) {
  return useQuery({
    queryKey: key,
    enabled,
    queryFn: () => apiFetch<TenantSAMLSettings>('/identity/saml'),
  })
}

/** Saving is audited and needs directory.write; the server validates the metadata. */
export function useSaveTenantSAMLSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (input: TenantSAMLSettingsInput) =>
      apiFetch<TenantSAMLSettings>('/identity/saml', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      }),
    onSuccess: (settings) => qc.setQueryData(key, settings),
  })
}

export function useRemoveTenantSAMLSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => apiFetch<void>('/identity/saml', { method: 'DELETE' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
  })
}
