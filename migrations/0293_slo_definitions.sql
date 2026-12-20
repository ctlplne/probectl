-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Tenant-authored SLOs (FX-48, F42). A tenant creates, edits and deletes its
-- own OpenSLO v1 definitions through the API, CLI or UI; the control plane
-- loads them beside the deployment's definitions directory. The document is
-- the canonical OpenSLO YAML the control plane validated and bound to the
-- tenant. Who changed it is in the tenant's audit stream, not here.

CREATE TABLE IF NOT EXISTS slo_definitions (
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        text        NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    document    text        NOT NULL CHECK (length(document) BETWEEN 1 AND 65536),
    revision    integer     NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

ALTER TABLE slo_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE slo_definitions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON slo_definitions;
CREATE POLICY tenant_isolation ON slo_definitions
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON slo_definitions TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON slo_definitions;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON slo_definitions
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE slo_definitions ENABLE ALWAYS TRIGGER tenant_write_fence;
