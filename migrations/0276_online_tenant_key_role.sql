-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- G7-1/G7-6: a request-serving SQL connection can set its tenant GUC, so it
-- must not be able to read or mutate another tenant's wrapped KEK by assuming
-- probectl_app. Only the separately credentialed online key pool may assume
-- this role. The key-definer's fixed governance/rewrap/erasure functions remain
-- separate from online per-tenant operations.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'probectl_key_online') THEN
        CREATE ROLE probectl_key_online NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
END $$;
GRANT USAGE ON SCHEMA public TO probectl_key_online;
GRANT SELECT, INSERT, UPDATE ON public.tenant_keys TO probectl_key_online;
REVOKE ALL ON public.tenant_keys FROM PUBLIC, probectl_app, probectl_provider;

-- The original tenant_isolation policy applied to PUBLIC. Permissive policies
-- are ORed in PostgreSQL, so leaving it in place would bypass the write
-- lifecycle check below. Read is allowed for an existing key chain; new or
-- retired key material cannot be written once offboarding has fenced writes.
DROP POLICY IF EXISTS tenant_isolation ON public.tenant_keys;
DROP POLICY IF EXISTS key_online_select ON public.tenant_keys;
DROP POLICY IF EXISTS key_online_insert ON public.tenant_keys;
DROP POLICY IF EXISTS key_online_update ON public.tenant_keys;

CREATE OR REPLACE FUNCTION public.probectl_key_tenant_writable(p_tenant uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_tenant IS NULL THEN
        RETURN false;
    END IF;
    -- The erasure fence takes the matching EXCLUSIVE lock before changing
    -- status. This shared lock stays held until the key transaction commits.
    PERFORM pg_advisory_xact_lock_shared(
        hashtextextended('tenant-write:' || p_tenant::text, 0));
    RETURN EXISTS (
        SELECT 1 FROM public.tenants
         WHERE id = p_tenant AND status IN ('active', 'suspended')
           AND audit_write_fenced_at IS NULL
    );
END
$$;
ALTER FUNCTION public.probectl_key_tenant_writable(uuid) OWNER TO probectl_key_definer;
REVOKE ALL ON FUNCTION public.probectl_key_tenant_writable(uuid)
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_key_tenant_writable(uuid)
    TO probectl_key_online;

CREATE POLICY key_online_select ON public.tenant_keys
    FOR SELECT TO probectl_key_online
    USING (tenant_id = nullif(current_setting('probectl.tenant_id', true), '')::uuid);
CREATE POLICY key_online_insert ON public.tenant_keys
    FOR INSERT TO probectl_key_online
    WITH CHECK (tenant_id = nullif(current_setting('probectl.tenant_id', true), '')::uuid
                AND public.probectl_key_tenant_writable(tenant_id));
CREATE POLICY key_online_update ON public.tenant_keys
    FOR UPDATE TO probectl_key_online
    USING (tenant_id = nullif(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('probectl.tenant_id', true), '')::uuid
                AND public.probectl_key_tenant_writable(tenant_id));

ALTER TABLE public.tenant_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_keys FORCE ROW LEVEL SECURITY;
