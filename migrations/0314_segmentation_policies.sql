-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Segmentation policies that a tenant declares for itself, through the API, the
-- CLI or the console. They judge that tenant's traffic alone, so every deployment
-- profile accepts them; the server's policy directory stays for one-tenant
-- deployments. Who changed a policy is in the tenant's audit stream, not here.

CREATE TABLE IF NOT EXISTS segmentation_policies (
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        text        NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    policy      jsonb       NOT NULL CHECK (jsonb_typeof(policy) = 'object' AND length(policy::text) <= 1048576),
    revision    integer     NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

ALTER TABLE segmentation_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE segmentation_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON segmentation_policies;
CREATE POLICY tenant_isolation ON segmentation_policies
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON segmentation_policies TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON segmentation_policies;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON segmentation_policies
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE segmentation_policies ENABLE ALWAYS TRIGGER tenant_write_fence;
