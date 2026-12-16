-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A tenant admin's approved internal destinations for outbound deliveries
-- (alert webhooks and chat/paging overrides): exact hostnames or narrow
-- private CIDRs. The SSRF guard stays deny-by-default; loopback, link-local
-- and metadata addresses are refused whatever this list holds
-- (docs/guardrails.md G7-12). Every change is audited by the API.
CREATE TABLE IF NOT EXISTS tenant_egress_allowlist (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    entry       text        NOT NULL CHECK (length(entry) BETWEEN 1 AND 253),
    note        text        NOT NULL DEFAULT '' CHECK (length(note) <= 200),
    created_by  text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, entry)
);

CREATE INDEX IF NOT EXISTS tenant_egress_allowlist_tenant_idx ON tenant_egress_allowlist (tenant_id);

ALTER TABLE tenant_egress_allowlist ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_egress_allowlist FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON tenant_egress_allowlist;
CREATE POLICY tenant_isolation ON tenant_egress_allowlist
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, DELETE ON tenant_egress_allowlist TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON tenant_egress_allowlist;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON tenant_egress_allowlist
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE tenant_egress_allowlist ENABLE ALWAYS TRIGGER tenant_write_fence;
