-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- G7-1: the request-serving role must not choose whose replay claims to
-- erase. Bind deletion to the provider-authorized tenants row transition that
-- establishes the offboarding fence. A NOLOGIN, NOBYPASSRLS trigger owner has
-- only SELECT/DELETE on replay claims; it has no general tenant-data access.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'probectl_syslog_replay_eraser') THEN
        CREATE ROLE probectl_syslog_replay_eraser NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
END $$;
GRANT USAGE, CREATE ON SCHEMA public TO probectl_syslog_replay_eraser;
GRANT SELECT, DELETE ON public.device_syslog_replay TO probectl_syslog_replay_eraser;
GRANT EXECUTE ON FUNCTION public.probectl_tenant_audit_schema(uuid)
    TO probectl_syslog_replay_eraser;

-- Existing silos need the same narrow grant. ee/silo's provision/catch-up
-- recipes grant it for new and repaired silos after this migration.
DO $silo_replay_eraser$
DECLARE silo record;
BEGIN
    FOR silo IN SELECT nspname FROM pg_namespace
        WHERE nspname ~ '^t_[0-9a-f]{32}$'
    LOOP
        IF to_regclass(format('%I.device_syslog_replay', silo.nspname)) IS NULL THEN
            CONTINUE;
        END IF;
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO probectl_syslog_replay_eraser', silo.nspname);
        EXECUTE format('GRANT SELECT, DELETE ON %I.device_syslog_replay TO probectl_syslog_replay_eraser', silo.nspname);
    END LOOP;
END
$silo_replay_eraser$;

CREATE OR REPLACE FUNCTION public.probectl_erase_syslog_replays_on_fence()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
    v_schema text;
    v_prior_scope text;
    v_remaining bigint;
BEGIN
    IF TG_OP <> 'UPDATE' OR NEW.status <> 'offboarding'
       OR NEW.audit_write_fenced_at IS NULL THEN
        RAISE EXCEPTION 'syslog replay erasure requires a fenced offboarding update'
            USING ERRCODE = '42501';
    END IF;
    v_schema := public.probectl_tenant_audit_schema(NEW.id);
    IF v_schema IS NULL THEN
        RAISE EXCEPTION 'syslog replay erasure tenant is unknown' USING ERRCODE = '42501';
    END IF;
    -- The trusted tenant registry row, rather than a caller-supplied GUC or
    -- function argument, sets the FORCE-RLS scope for the exact physical table.
    v_prior_scope := current_setting('probectl.tenant_id', true);
    PERFORM set_config('probectl.tenant_id', NEW.id::text, true);
    EXECUTE format('DELETE FROM %I.device_syslog_replay WHERE tenant_id=$1', v_schema)
        USING NEW.id;
    EXECUTE format('SELECT count(*) FROM %I.device_syslog_replay WHERE tenant_id=$1', v_schema)
        INTO v_remaining USING NEW.id;
    IF v_remaining <> 0 THEN
        RAISE EXCEPTION 'syslog replay erasure did not reach zero rows';
    END IF;
    PERFORM set_config('probectl.tenant_id', coalesce(v_prior_scope, ''), true);
    RETURN NEW;
END
$$;
ALTER FUNCTION public.probectl_erase_syslog_replays_on_fence()
    OWNER TO probectl_syslog_replay_eraser;
REVOKE ALL ON FUNCTION public.probectl_erase_syslog_replays_on_fence()
    FROM PUBLIC, probectl_app, probectl_provider;

DROP TRIGGER IF EXISTS erase_syslog_replays_on_fence ON public.tenants;
CREATE TRIGGER erase_syslog_replays_on_fence
    AFTER UPDATE OF status, audit_write_fenced_at ON public.tenants
    FOR EACH ROW
    WHEN (NEW.status = 'offboarding' AND NEW.audit_write_fenced_at IS NOT NULL)
    EXECUTE FUNCTION public.probectl_erase_syslog_replays_on_fence();
ALTER TABLE public.tenants ENABLE ALWAYS TRIGGER erase_syslog_replays_on_fence;
REVOKE CREATE ON SCHEMA public FROM probectl_syslog_replay_eraser;

-- Release N-1 still calls this function after fencing. Leave its signature
-- callable for rolling upgrades, but remove all privileged behavior. The
-- fence trigger has already erased the rows in the same provider transaction.
CREATE OR REPLACE FUNCTION public.probectl_erase_fenced_syslog_replays(p_tenant uuid)
RETURNS bigint
LANGUAGE sql SECURITY INVOKER SET search_path = pg_catalog, public
AS $$ SELECT 0::bigint $$;
REVOKE ALL ON FUNCTION public.probectl_erase_fenced_syslog_replays(uuid)
    FROM PUBLIC, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_erase_fenced_syslog_replays(uuid)
    TO probectl_app;
