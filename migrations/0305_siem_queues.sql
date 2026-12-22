-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Security events wait here, per tenant, until the SIEM has accepted them. They
-- used to wait in memory, where a restart lost them and a stalled SIEM held up
-- every other output of the same bus lane. A row is deleted when the SIEM takes
-- it, so the table is empty while the SIEM keeps up. The digest is of the event,
-- so a bus message that is delivered twice is queued once.
CREATE TABLE IF NOT EXISTS siem_queue (
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    digest      bytea       NOT NULL CHECK (octet_length(digest) = 32),
    event       jsonb       NOT NULL,
    attempts    integer     NOT NULL DEFAULT 0,
    queued_at   timestamptz NOT NULL DEFAULT now(),
    next_try_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, digest)
);
CREATE INDEX IF NOT EXISTS siem_queue_order_idx ON siem_queue (tenant_id, queued_at);

ALTER TABLE siem_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE siem_queue FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON siem_queue;
CREATE POLICY tenant_isolation ON siem_queue
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON siem_queue TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON siem_queue;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON siem_queue
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE siem_queue ENABLE ALWAYS TRIGGER tenant_write_fence;

-- How far the provider's own audit stream has been exported to the SIEM that
-- only the provider reads. It holds no tenant data, and tenants cannot reach it.
CREATE TABLE IF NOT EXISTS provider_siem_delivery (
    singleton  boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    last_seq   bigint      NOT NULL CHECK (last_seq >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON provider_siem_delivery FROM PUBLIC, probectl_app;
GRANT SELECT, INSERT, UPDATE ON provider_siem_delivery TO probectl_provider;
