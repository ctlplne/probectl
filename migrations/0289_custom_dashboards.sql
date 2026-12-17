-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Custom dashboards (blind test G4): a user's own board of panels (test
-- charts, live counts, firing alerts, top talkers) on a rolling window. The
-- layout is validated by the API, which also checks every referenced test
-- belongs to the tenant. Owner-only edits; "shared" makes a board readable by
-- the rest of the tenant. Saved report views stay in dashboard_views.
CREATE TABLE IF NOT EXISTS custom_dashboards (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    owner_id    text        NOT NULL CHECK (length(owner_id) BETWEEN 1 AND 200),
    name        text        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    shared      boolean     NOT NULL DEFAULT false,
    layout      jsonb       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS custom_dashboards_tenant_owner_updated_idx
    ON custom_dashboards (tenant_id, owner_id, updated_at DESC);

ALTER TABLE custom_dashboards ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_dashboards FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON custom_dashboards;
CREATE POLICY tenant_isolation ON custom_dashboards
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON custom_dashboards TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON custom_dashboards;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON custom_dashboards
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE custom_dashboards ENABLE ALWAYS TRIGGER tenant_write_fence;
