-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The routers a tenant takes flow from, added in the console: one address each,
-- with the name and the site people know it by. The tenant's flow collectors ask
-- for this list with a token that can do nothing else, and take flow from these
-- addresses besides the ones in their own files.

INSERT INTO public.permissions(key,description) VALUES
    ('flow.senders.collect','Read which routers a flow collector takes flow from (a flow collector''s token)')
ON CONFLICT(key) DO NOTHING;

INSERT INTO public.role_permissions(tenant_id,role_id,permission_key)
 SELECT r.tenant_id,r.id,'flow.senders.collect' FROM public.roles r
 JOIN public.tenants t ON t.id=r.tenant_id
 WHERE r.slug='admin' AND r.is_system
   AND t.status IN ('active','suspended') AND t.audit_write_fenced_at IS NULL
ON CONFLICT(role_id,permission_key) DO NOTHING;

DO $flow_senders_grants$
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
            SELECT r.tenant_id,r.id,''flow.senders.collect'' FROM %I.roles r
            WHERE r.tenant_id=$1 AND r.is_system AND r.slug=''admin''
            ON CONFLICT(role_id,permission_key) DO NOTHING',schema_name,schema_name)
            USING tenant.id;
    END LOOP;
END
$flow_senders_grants$;

CREATE TABLE IF NOT EXISTS flow_senders (
    tenant_id  uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    address    inet        NOT NULL CHECK (masklen(address) = CASE family(address) WHEN 4 THEN 32 ELSE 128 END),
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    site       text        NOT NULL DEFAULT '' CHECK (length(site) <= 120),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, address)
);

ALTER TABLE flow_senders ENABLE ROW LEVEL SECURITY;
ALTER TABLE flow_senders FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON flow_senders;
CREATE POLICY tenant_isolation ON flow_senders
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON flow_senders TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON flow_senders;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON flow_senders
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE flow_senders ENABLE ALWAYS TRIGGER tenant_write_fence;

-- What a collector says about itself when it asks for work: the ports it takes
-- flow on and the addresses it has, or the names of its device credentials. The
-- console shows it to whoever sets up a router. Never a secret.
-- lock-ok: additive nullable column with no default.
SET LOCAL lock_timeout = '5s';
DO $collector_report$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'agents' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.agents ADD COLUMN IF NOT EXISTS collector_report jsonb', target.schema_name);
    END LOOP;
END;
$collector_report$;
