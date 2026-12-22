-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The audit clean-up worker does all its work as probectl_audit_pruner. Its
-- login used to borrow the app and provider roles for the reads and the
-- receipts, and so could reach everything those two reach. Here the pruner gets
-- the few rights the job needs, and the login needs no other role:
--   * the list of tenants, and how long each keeps its audit records;
--   * reading a tenant's audit stream, its head and its export cursor, bound to
--     one tenant by the same row policies as the app role;
--   * appending the receipt of what was pruned;
--   * the provider's own audit stream and the proofs of what was exported.
-- Expand only: nothing is revoked, so the previous release keeps running.
GRANT SELECT (id, status, isolation_model) ON public.tenants TO probectl_audit_pruner;
GRANT SELECT (tenant_id, audit_retention_days) ON public.tenant_retention TO probectl_audit_pruner;
DROP POLICY IF EXISTS audit_maintenance_read ON public.tenant_retention;
CREATE POLICY audit_maintenance_read ON public.tenant_retention
    FOR SELECT TO probectl_audit_pruner USING (true);

GRANT SELECT ON public.audit_stream_heads, public.ir_attribution_heads TO probectl_audit_pruner;
DROP POLICY IF EXISTS audit_maintenance_read ON public.audit_stream_heads;
CREATE POLICY audit_maintenance_read ON public.audit_stream_heads
    FOR SELECT TO probectl_audit_pruner
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS audit_maintenance_read ON public.ir_attribution_heads;
CREATE POLICY audit_maintenance_read ON public.ir_attribution_heads
    FOR SELECT TO probectl_audit_pruner
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS audit_maintenance_read ON public.ir_attribution_records;
CREATE POLICY audit_maintenance_read ON public.ir_attribution_records
    FOR SELECT TO probectl_audit_pruner
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);

GRANT SELECT ON public.ir_attribution_worm_coverage, public.ir_attribution_worm_coverage_head
    TO probectl_audit_pruner;
GRANT INSERT ON public.provider_audit_events TO probectl_audit_pruner;
GRANT SELECT, INSERT, UPDATE ON public.provider_audit_stream_head TO probectl_audit_pruner;
GRANT EXECUTE ON FUNCTION public.probectl_tenant_audit_schema(uuid) TO probectl_audit_pruner;
GRANT EXECUTE ON FUNCTION public.probectl_tenant_audit_writes_allowed() TO probectl_audit_pruner;
GRANT EXECUTE ON FUNCTION public.probectl_advance_tenant_audit_head(
    uuid, bigint, text, bigint, text, bigint, text, bytea
) TO probectl_audit_pruner;
GRANT EXECUTE ON FUNCTION public.probectl_advance_tenant_audit_prune_anchor(
    uuid, bigint, text, bigint, text
) TO probectl_audit_pruner;

-- The tenant tables, in the shared schema and in every tenant's own.
DO $audit_maintenance$
DECLARE
    schema_name text;
BEGIN
    FOR schema_name IN
        SELECT 'public'
        UNION ALL
        SELECT n.nspname FROM public.tenants t
          JOIN pg_catalog.pg_namespace n ON n.nspname = 't_' || replace(lower(t.id::text), '-', '')
    LOOP
        IF schema_name <> 'public' THEN
            EXECUTE format('GRANT USAGE ON SCHEMA %I TO probectl_audit_pruner', schema_name);
        END IF;
        IF to_regclass(format('%I.audit_events', schema_name)) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT, INSERT ON %I.audit_events TO probectl_audit_pruner', schema_name);
            EXECUTE format('DROP POLICY IF EXISTS tenant_audit_write_eligibility ON %I.audit_events', schema_name);
            EXECUTE format('CREATE POLICY tenant_audit_write_eligibility ON %I.audit_events AS RESTRICTIVE
                FOR INSERT TO probectl_app, probectl_audit_pruner
                WITH CHECK (public.probectl_tenant_audit_writes_allowed())', schema_name);
        END IF;
        IF to_regclass(format('%I.siem_delivery', schema_name)) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON %I.siem_delivery TO probectl_audit_pruner', schema_name);
        END IF;
        IF to_regclass(format('%I.ir_attribution_records', schema_name)) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON %I.ir_attribution_records TO probectl_audit_pruner', schema_name);
        END IF;
    END LOOP;
END
$audit_maintenance$;
