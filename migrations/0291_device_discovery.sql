-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Device discovery from the console (blind test G3). A tenant admin asks one
-- of the tenant's device collectors to scan private ranges with the SNMP
-- credentials configured on that collector (only their names are stored
-- here), reviews what answered, and approves devices; the collector then
-- polls the approved devices. Jobs may rescan on a schedule.

INSERT INTO public.permissions(key,description) VALUES
    ('device.discovery.collect','Pull device-discovery work and report its results (a device collector''s token)')
ON CONFLICT(key) DO NOTHING;

INSERT INTO public.role_permissions(tenant_id,role_id,permission_key)
 SELECT r.tenant_id,r.id,p.key FROM public.roles r
 JOIN public.tenants t ON t.id=r.tenant_id CROSS JOIN public.permissions p
 WHERE r.slug='admin' AND r.is_system
   AND p.key='device.discovery.collect'
   AND t.status IN ('active','suspended') AND t.audit_write_fenced_at IS NULL
ON CONFLICT(role_id,permission_key) DO NOTHING;

DO $device_discovery_grants$
DECLARE
    tenant record;
    schema_name text;
BEGIN
    FOR tenant IN SELECT id FROM public.tenants
        WHERE status IN ('active','suspended') AND audit_write_fenced_at IS NULL
        ORDER BY id
    LOOP
        schema_name := 't_' || replace(lower(tenant.id::text),'-','');
        IF to_regclass(format('%I.roles',schema_name)) IS NULL
            OR to_regclass(format('%I.role_permissions',schema_name)) IS NULL THEN
            CONTINUE;
        END IF;
        EXECUTE format('INSERT INTO %I.role_permissions(tenant_id,role_id,permission_key)
            SELECT r.tenant_id,r.id,p.key FROM %I.roles r CROSS JOIN public.permissions p
            WHERE r.tenant_id=$1 AND r.is_system AND r.slug=''admin''
              AND p.key=''device.discovery.collect''
            ON CONFLICT(role_id,permission_key) DO NOTHING',schema_name,schema_name)
            USING tenant.id;
    END LOOP;
END
$device_discovery_grants$;

CREATE TABLE IF NOT EXISTS device_discovery_jobs (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    collector_id  text        NOT NULL CHECK (length(collector_id) BETWEEN 1 AND 200),
    name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    ranges        text[]      NOT NULL CHECK (cardinality(ranges) BETWEEN 1 AND 16),
    credentials   jsonb       NOT NULL,
    rescan_hours  integer     NOT NULL DEFAULT 0 CHECK (rescan_hours IN (0, 6, 12, 24, 168)),
    status        text        NOT NULL DEFAULT 'queued'
                              CHECK (status IN ('queued', 'running', 'review', 'failed')),
    last_error    text        NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
    next_run_at   timestamptz,
    started_at    timestamptz,
    finished_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS device_discovery_jobs_collector_idx
    ON device_discovery_jobs (tenant_id, collector_id, next_run_at);

CREATE TABLE IF NOT EXISTS device_discovery_results (
    tenant_id     uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    job_id        uuid        NOT NULL REFERENCES device_discovery_jobs(id) ON DELETE CASCADE,
    address       text        NOT NULL CHECK (length(address) BETWEEN 1 AND 64),
    device        jsonb       NOT NULL,
    decision      text        NOT NULL DEFAULT 'pending'
                              CHECK (decision IN ('pending', 'approved', 'ignored')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    decided_at    timestamptz,
    PRIMARY KEY (tenant_id, job_id, address)
);

ALTER TABLE device_discovery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_discovery_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON device_discovery_jobs;
CREATE POLICY tenant_isolation ON device_discovery_jobs
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_discovery_jobs TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON device_discovery_jobs;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON device_discovery_jobs
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE device_discovery_jobs ENABLE ALWAYS TRIGGER tenant_write_fence;

ALTER TABLE device_discovery_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_discovery_results FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON device_discovery_results;
CREATE POLICY tenant_isolation ON device_discovery_results
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_discovery_results TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON device_discovery_results;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON device_discovery_results
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE device_discovery_results ENABLE ALWAYS TRIGGER tenant_write_fence;
