-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- One signed HMAC syslog frame can create at most one event. The receiver
-- inserts this nonce and the event in the same tenant transaction; the unique
-- key arbitrates concurrent replicas. The tenant erasure fence also covers the
-- replay state. Silo provisioning/catch-up copies every tenant-owned table
-- from public and installs its schema-tenant RLS guard.
CREATE TABLE IF NOT EXISTS public.device_syslog_replay (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    source_name text NOT NULL CHECK (char_length(source_name) BETWEEN 1 AND 128),
    nonce text NOT NULL CHECK (nonce ~ '^[0-9a-f]{32}$'),
    signed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, source_name, nonce)
);
CREATE INDEX IF NOT EXISTS device_syslog_replay_expiry
    ON public.device_syslog_replay (tenant_id, received_at);

ALTER TABLE public.device_syslog_replay ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.device_syslog_replay FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON public.device_syslog_replay;
CREATE POLICY tenant_isolation ON public.device_syslog_replay
    USING (tenant_id = nullif(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('probectl.tenant_id', true), '')::uuid);
-- The request role may claim a nonce but cannot inspect, change or erase the
-- ledger. Default privileges from 0007 otherwise grant UPDATE/DELETE here.
REVOKE ALL ON public.device_syslog_replay FROM PUBLIC, probectl_app, probectl_provider;
GRANT INSERT ON public.device_syslog_replay TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON public.device_syslog_replay;
CREATE TRIGGER tenant_write_fence BEFORE INSERT OR UPDATE ON public.device_syslog_replay
    FOR EACH ROW EXECUTE FUNCTION public.probectl_enforce_tenant_write_fence();
ALTER TABLE public.device_syslog_replay ENABLE ALWAYS TRIGGER tenant_write_fence;

-- Cleanup is fixed to rows older than twice the signature window. The caller
-- chooses no cutoff, nonce or schema; the function resolves the physical
-- tenant table under a fixed search_path and returns no sibling row count.
CREATE OR REPLACE FUNCTION public.probectl_prune_syslog_replays(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $probectl_prune_syslog_replays$
DECLARE
    v_schema text;
BEGIN
    IF p_tenant IS NULL OR p_tenant <> nullif(current_setting('probectl.tenant_id', true), '')::uuid THEN
        RAISE EXCEPTION 'syslog replay cleanup requires its tenant scope' USING ERRCODE = '42501';
    END IF;
    v_schema := public.probectl_tenant_audit_schema(p_tenant);
    IF v_schema IS NULL THEN
        RAISE EXCEPTION 'syslog replay cleanup tenant is unknown' USING ERRCODE = '42501';
    END IF;
    EXECUTE format('DELETE FROM %I.device_syslog_replay WHERE tenant_id=$1 AND received_at < now() - interval ''15 minutes''', v_schema)
    USING p_tenant;
END
$probectl_prune_syslog_replays$;
REVOKE ALL ON FUNCTION public.probectl_prune_syslog_replays(uuid) FROM PUBLIC, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_prune_syslog_replays(uuid) TO probectl_app;
