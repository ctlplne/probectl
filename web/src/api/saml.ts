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
  /** What the IdP admin registers for this tenant, on this host. */
  sp_entity_id?: string
  acs_url?: string
  login_url?: string
  /** Why the service provider URLs cannot be computed (no base URL). */
  unavailable?: string
}

export interface TenantSAMLSettingsInput {
  idp_metadata_xml: string
  email_attribute?: string
  name_attribute?: string
  enabled?: boolean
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
