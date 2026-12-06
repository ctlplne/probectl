-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- G7-1: signed syslog replay rows are insert-only to the app role. Full-tenant
-- erasure must use a function that checks the durable offboarding write fence
-- and resolves the tenant's actual public or silo table from the registry.
CREATE OR REPLACE FUNCTION public.probectl_erase_fenced_syslog_replays(p_tenant uuid)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_schema text;
    v_deleted bigint;
    v_remaining bigint;
BEGIN
    IF p_tenant IS NULL THEN
        RAISE EXCEPTION 'syslog replay erasure requires a tenant';
    END IF;
    PERFORM 1 FROM public.tenants
     WHERE id = p_tenant AND status = 'offboarding'
       AND audit_write_fenced_at IS NOT NULL FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'syslog replay erasure requires an offboarding write fence';
    END IF;
    v_schema := public.probectl_tenant_audit_schema(p_tenant);
    IF v_schema IS NULL THEN
        RAISE EXCEPTION 'syslog replay erasure tenant is unknown';
    END IF;
    EXECUTE format('DELETE FROM %I.device_syslog_replay WHERE tenant_id=$1', v_schema)
        USING p_tenant;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    EXECUTE format('SELECT count(*) FROM %I.device_syslog_replay WHERE tenant_id=$1', v_schema)
        INTO v_remaining USING p_tenant;
    IF v_remaining <> 0 THEN
        RAISE EXCEPTION 'syslog replay erasure did not reach zero rows';
    END IF;
    RETURN v_deleted;
END
$$;
REVOKE ALL ON FUNCTION public.probectl_erase_fenced_syslog_replays(uuid)
    FROM PUBLIC, probectl_provider, probectl_app;
GRANT EXECUTE ON FUNCTION public.probectl_erase_fenced_syslog_replays(uuid)
    TO probectl_app;
