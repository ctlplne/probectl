-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- G7-1/G7-5: provider operators must not inherit table-wide access to
-- encrypted tenant KEKs, opaque credential locators, or revocation records.
-- Function owners have no login and are not granted to request-serving roles.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'probectl_key_definer') THEN
        CREATE ROLE probectl_key_definer NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'probectl_key_rewrap') THEN
        CREATE ROLE probectl_key_rewrap NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
END $$;

GRANT USAGE, CREATE ON SCHEMA public TO probectl_key_definer, probectl_pretenant_auth;
GRANT USAGE ON SCHEMA public TO probectl_key_rewrap;
GRANT SELECT (id, status, audit_write_fenced_at) ON public.tenants
    TO probectl_key_definer, probectl_pretenant_auth;
-- PostgreSQL requires UPDATE privilege to acquire FOR SHARE row locks.
GRANT UPDATE (status) ON public.tenants
    TO probectl_key_definer, probectl_pretenant_auth;
GRANT SELECT, UPDATE, DELETE ON public.tenant_keys TO probectl_key_definer;
DROP POLICY IF EXISTS key_definer_access ON public.tenant_keys;
CREATE POLICY key_definer_access ON public.tenant_keys
    FOR ALL TO probectl_key_definer USING (true) WITH CHECK (true);

-- The provider console sees only the active mode, never wrapped bytes or a
-- BYOK secret reference. The exact tenant id is part of the function call.
CREATE OR REPLACE FUNCTION public.probectl_tenant_key_mode(p_tenant uuid)
RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
    SELECT COALESCE((
        SELECT k.mode FROM public.tenant_keys AS k
         WHERE k.tenant_id = p_tenant AND k.state = 'active'
    ), 'none')
$$;
ALTER FUNCTION public.probectl_tenant_key_mode(uuid) OWNER TO probectl_key_definer;
REVOKE ALL ON FUNCTION public.probectl_tenant_key_mode(uuid)
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_tenant_key_mode(uuid) TO probectl_provider;

-- A provider lifecycle transaction may destroy/erase ONLY a tenant already
-- offboarding behind its audit write fence. FOR SHARE serializes with tenant
-- status updates, including a concurrent attempt to reactivate the tenant.
CREATE OR REPLACE FUNCTION public.probectl_destroy_fenced_tenant_keys(
    p_tenant uuid, p_destroyed_at timestamptz, p_actor text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE n bigint;
BEGIN
    IF p_tenant IS NULL OR p_destroyed_at IS NULL OR NULLIF(p_actor, '') IS NULL THEN
        RAISE EXCEPTION 'tenant key destruction requires tenant, time and actor';
    END IF;
    PERFORM 1 FROM public.tenants
     WHERE id = p_tenant AND status = 'offboarding'
       AND audit_write_fenced_at IS NOT NULL FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant key destruction requires an offboarding write fence';
    END IF;
    UPDATE public.tenant_keys
       SET state = 'destroyed', wrapped_kek = NULL, byok_ref = '',
           destroyed_at = p_destroyed_at, destroyed_by = p_actor
     WHERE tenant_id = p_tenant AND state <> 'destroyed';
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END
$$;
ALTER FUNCTION public.probectl_destroy_fenced_tenant_keys(uuid, timestamptz, text)
    OWNER TO probectl_key_definer;
REVOKE ALL ON FUNCTION public.probectl_destroy_fenced_tenant_keys(uuid, timestamptz, text)
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_destroy_fenced_tenant_keys(uuid, timestamptz, text)
    TO probectl_provider;

CREATE OR REPLACE FUNCTION public.probectl_erase_fenced_tenant_keys(p_tenant uuid)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE n bigint;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant key erasure requires a tenant';
    END IF;
    PERFORM 1 FROM public.tenants
     WHERE id = p_tenant AND status = 'offboarding'
       AND audit_write_fenced_at IS NOT NULL FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant key erasure requires an offboarding write fence';
    END IF;
    DELETE FROM public.tenant_keys WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF EXISTS (SELECT 1 FROM public.tenant_keys WHERE tenant_id = p_tenant) THEN
        RAISE EXCEPTION 'tenant key erasure did not reach zero rows';
    END IF;
    RETURN n;
END
$$;
ALTER FUNCTION public.probectl_erase_fenced_tenant_keys(uuid)
    OWNER TO probectl_key_definer;
REVOKE ALL ON FUNCTION public.probectl_erase_fenced_tenant_keys(uuid)
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_erase_fenced_tenant_keys(uuid)
    TO probectl_provider;

-- One-shot envelope maintenance can inventory only managed wrapped KEKs and
-- compare-and-swap the exact old ciphertext. It cannot read BYOK refs or
-- alter mode, state, ownership, or any other key column.
CREATE OR REPLACE FUNCTION public.probectl_list_managed_keks()
RETURNS TABLE(tenant_id uuid, version integer, wrapped_kek bytea)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
    SELECT k.tenant_id, k.version, k.wrapped_kek
      FROM public.tenant_keys AS k
     WHERE k.mode = 'managed' AND k.state <> 'destroyed'
       AND k.wrapped_kek IS NOT NULL
     ORDER BY k.tenant_id, k.version
$$;
ALTER FUNCTION public.probectl_list_managed_keks() OWNER TO probectl_key_definer;
REVOKE ALL ON FUNCTION public.probectl_list_managed_keks()
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_list_managed_keks() TO probectl_key_rewrap;

CREATE OR REPLACE FUNCTION public.probectl_cas_managed_kek(
    p_tenant uuid, p_version integer, p_old bytea, p_new bytea
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE n bigint;
BEGIN
    IF p_tenant IS NULL OR p_version IS NULL OR p_old IS NULL OR p_new IS NULL
       OR length(p_new) = 0 THEN
        RAISE EXCEPTION 'managed KEK compare-and-swap requires complete arguments';
    END IF;
    UPDATE public.tenant_keys
       SET wrapped_kek = p_new
     WHERE tenant_id = p_tenant AND version = p_version
       AND mode = 'managed' AND state <> 'destroyed'
       AND wrapped_kek = p_old;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n = 1;
END
$$;
ALTER FUNCTION public.probectl_cas_managed_kek(uuid, integer, bytea, bytea)
    OWNER TO probectl_key_definer;
REVOKE ALL ON FUNCTION public.probectl_cas_managed_kek(uuid, integer, bytea, bytea)
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_cas_managed_kek(uuid, integer, bytea, bytea)
    TO probectl_key_rewrap;

-- This owner already has the deliberate pre-tenant table policy. It accepts
-- only a fenced tenant, fixed tables, and no caller-supplied identifier.
CREATE OR REPLACE FUNCTION public.probectl_erase_fenced_preauth_metadata(p_tenant uuid)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE n bigint := 0;
DECLARE deleted bigint;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'pre-tenant metadata erasure requires a tenant';
    END IF;
    PERFORM 1 FROM public.tenants
     WHERE id = p_tenant AND status = 'offboarding'
       AND audit_write_fenced_at IS NOT NULL FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pre-tenant metadata erasure requires an offboarding write fence';
    END IF;
    DELETE FROM public.credential_locators WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    n := n + deleted;
    DELETE FROM public.agent_identity_revocations WHERE tenant_id = p_tenant;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    n := n + deleted;
    IF EXISTS (SELECT 1 FROM public.credential_locators WHERE tenant_id = p_tenant)
       OR EXISTS (SELECT 1 FROM public.agent_identity_revocations WHERE tenant_id = p_tenant) THEN
        RAISE EXCEPTION 'pre-tenant metadata erasure did not reach zero rows';
    END IF;
    RETURN n;
END
$$;
ALTER FUNCTION public.probectl_erase_fenced_preauth_metadata(uuid)
    OWNER TO probectl_pretenant_auth;
REVOKE ALL ON FUNCTION public.probectl_erase_fenced_preauth_metadata(uuid)
    FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_erase_fenced_preauth_metadata(uuid)
    TO probectl_provider;

-- Contract phase: any older process still attempting raw provider table
-- access errors rather than silently counting hidden rows as erased.
DROP POLICY IF EXISTS provider_keys ON public.tenant_keys;
DROP POLICY IF EXISTS provider_locator_erasure ON public.credential_locators;
DROP POLICY IF EXISTS provider_revocation_erasure ON public.agent_identity_revocations;
REVOKE ALL ON public.tenant_keys, public.credential_locators,
    public.agent_identity_revocations FROM PUBLIC, probectl_provider;
-- Migration 0007's default grants gave the request role DELETE despite 0030
-- listing only SELECT/INSERT/UPDATE. Ordinary rotation never deletes a key;
-- fenced offboarding is the sole deletion path.
REVOKE DELETE ON public.tenant_keys FROM probectl_app;
REVOKE CREATE ON SCHEMA public FROM probectl_key_definer, probectl_pretenant_auth;
