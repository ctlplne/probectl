-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A tenant's own cost maps (FX-48, F41): zone, owner and budget rules in the
-- wire formats of PROBECTL_COST_ZONES, _SERVICES and _BUDGETS. Bound to one
-- tenant, they price and attribute only that tenant's flows, so the
-- multi-tenant and regulated profiles, which refuse the deployment-wide
-- maps, accept them. Who changed them is in the tenant's audit stream.

CREATE TABLE IF NOT EXISTS tenant_cost_maps (
    tenant_id  uuid        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    zones      text        NOT NULL DEFAULT '' CHECK (length(zones) <= 65536),
    services   text        NOT NULL DEFAULT '' CHECK (length(services) <= 65536),
    budgets    text        NOT NULL DEFAULT '' CHECK (length(budgets) <= 16384),
    revision   integer     NOT NULL DEFAULT 1 CHECK (revision >= 1),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE tenant_cost_maps ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_cost_maps FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON tenant_cost_maps;
CREATE POLICY tenant_isolation ON tenant_cost_maps
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_cost_maps TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON tenant_cost_maps;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON tenant_cost_maps
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE tenant_cost_maps ENABLE ALWAYS TRIGGER tenant_write_fence;
