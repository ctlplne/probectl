// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

import { useMemo } from "react";
import { Select } from "../../../web/src/components";
import { useProviderData } from "./providerData";

export interface Tenant {
  id: string;
  slug: string;
  name: string;
  status: string;
  isolation_model?: string;
  residency?: string;
}

/** Every tenant of this deployment: one read, shared by all cards. */
export function useTenants() {
  return useProviderData<{ items: Tenant[] }>(
    ["tenants"],
    "/provider/v1/tenants",
  );
}

/** Chooses a tenant by its name, so that nobody has to look up an ID. */
export function TenantPicker({
  label,
  value,
  onChange,
  disabled = false,
}: {
  label: string;
  value: string;
  onChange: (id: string) => void;
  disabled?: boolean;
}) {
  const tenants = useTenants();
  return (
    <Select
      label={label}
      value={value}
      required
      disabled={disabled}
      hint={
        tenants.isError ? "The list of tenants could not be loaded." : undefined
      }
      onChange={(event) => onChange(event.target.value)}
      options={[
        {
          value: "",
          label: tenants.isPending ? "Loading…" : "Choose a tenant",
        },
        ...(tenants.data?.items ?? []).map((tenant) => ({
          value: tenant.id,
          label: `${tenant.name} (${tenant.slug})`,
        })),
      ]}
    />
  );
}

/** The name behind a tenant's ID. A tenant that is not in the list keeps its ID. */
export function useTenantName(): (id: string) => string {
  const { data } = useTenants();
  const names = useMemo(
    () =>
      new Map((data?.items ?? []).map((tenant) => [tenant.id, tenant.name])),
    [data?.items],
  );
  return (id) => names.get(id) ?? id;
}
