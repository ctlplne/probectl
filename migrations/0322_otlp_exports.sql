-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Where a tenant sends its test results as OpenTelemetry metrics: its own collector or
-- the service it uses for monitoring. The value of the header, which often is a key, is
-- sealed with the tenant's key. sent_until is how far the results have been sent.
CREATE TABLE IF NOT EXISTS otlp_exports (
    tenant_id    uuid        PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    endpoint     text        NOT NULL CHECK (length(endpoint) BETWEEN 1 AND 2048),
    header       text        NOT NULL DEFAULT '' CHECK (length(header) <= 128),
    secret       text        NOT NULL DEFAULT '',
    enabled      boolean     NOT NULL DEFAULT true,
    sent_until   timestamptz NOT NULL DEFAULT now(),
    last_sent_at timestamptz,
    failed_at    timestamptz,
    problem      text        NOT NULL DEFAULT '' CHECK (length(problem) <= 300),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE otlp_exports ENABLE ROW LEVEL SECURITY;
ALTER TABLE otlp_exports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON otlp_exports;
CREATE POLICY tenant_isolation ON otlp_exports
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON otlp_exports TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON otlp_exports;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON otlp_exports
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE otlp_exports ENABLE ALWAYS TRIGGER tenant_write_fence;
