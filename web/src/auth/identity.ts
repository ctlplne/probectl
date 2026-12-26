// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

import type { AuthContextValue } from './AuthProvider'

/** The `/v1/me` response (the server's authenticated view of the caller). */
export interface Me {
  tenant_id: string
  tenant_name?: string
  tenant_slug?: string
  user_id: string
  email: string
  display_name: string
  permissions?: string[]
  has_scoped_grants?: boolean
  rmm_inventory_sync?: boolean
  licensed_surfaces?: string[]
  /** Set for a screen in a hallway, which shows one board and may ask for nothing else. */
  screen?: { dashboard_id: string }
  tenant_time_zone?: string | null
  tenant_locale?: string | null
  time_zone?: string | null
  locale?: string | null
}

/** What the server says of the caller, the way the pages read it. A tenant user belongs to exactly ONE
 * tenant; the server resolves it from the session. Cross-tenant switching is a provider-plane operator
 * feature, not exposed in the tenant UI — so the list holds the single tenant and switchTenant is a no-op
 * (the always-visible indicator stays correct). */
export function identityOf(me: Me): Omit<AuthContextValue, 'signOut'> {
  const tenant = {
    id: me.tenant_id,
    name: me.tenant_name || me.tenant_id,
    slug: me.tenant_slug || me.tenant_id,
    time_zone: me.tenant_time_zone,
    locale: me.tenant_locale,
  }
  return {
    user: {
      id: me.user_id,
      name: me.display_name || me.email,
      email: me.email,
      time_zone: me.time_zone,
      locale: me.locale,
    },
    tenant,
    tenants: [tenant],
    permissions: me.permissions ?? [],
    hasScopedGrants: me.has_scoped_grants === true,
    rmmInventorySync: me.rmm_inventory_sync === true,
    licensedSurfaces: me.licensed_surfaces,
    switchTenant: () => {},
  }
}
