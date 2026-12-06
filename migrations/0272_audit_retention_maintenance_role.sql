-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Request-serving app/provider roles can set the tenant GUC themselves.
-- Neither may invoke the SECURITY DEFINER audit prefix delete.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'probectl_audit_pruner') THEN
        CREATE ROLE probectl_audit_pruner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    END IF;
END $$;
REVOKE ALL ON FUNCTION public.probectl_prune_tenant_audit_prefix(
    uuid, bigint, timestamptz, text
) FROM PUBLIC, probectl_app, probectl_provider;
GRANT EXECUTE ON FUNCTION public.probectl_prune_tenant_audit_prefix(
    uuid, bigint, timestamptz, text
) TO probectl_audit_pruner;

-- The provider role previously had direct DELETE on its audit stream. Keep
-- provider reads/appends on the API, but reserve deletion for maintenance.
REVOKE DELETE ON public.provider_audit_events FROM PUBLIC, probectl_app, probectl_provider;
GRANT SELECT, DELETE ON public.provider_audit_events TO probectl_audit_pruner;
