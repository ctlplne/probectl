-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A counted source event and its hourly counter increments commit in one
-- provider transaction. This durable identity survives a process restart and
-- deduplicates broker redelivery, including a commit whose acknowledgement was
-- lost. The digest is computed through internal/crypto; no raw event, payload,
-- credential, or broker key is stored here. Keep identities for the lifetime
-- of the tenant so a late replay cannot double-count a closed billing period.
-- Provider-owned, pooled billing state is removed and verified by the tenant
-- lifecycle's provider-row finalization, not copied into a tenant silo.
CREATE TABLE IF NOT EXISTS public.usage_event_journal (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    event_hash bytea NOT NULL CHECK (octet_length(event_hash) = 32),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_hash)
);

ALTER TABLE public.usage_event_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_event_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON public.usage_event_journal;
CREATE POLICY tenant_isolation ON public.usage_event_journal
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS provider_metering ON public.usage_event_journal;
-- The provider role reaches one tenant's identities at a time: the recorder and
-- the erasure finalizer bind probectl.tenant_id first, so this policy is not an
-- unconstrained cross-tenant read (docs/guardrails.md G7-1).
CREATE POLICY provider_metering ON public.usage_event_journal
    FOR ALL TO probectl_provider
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
REVOKE ALL ON public.usage_event_journal FROM PUBLIC, probectl_app;
GRANT SELECT, INSERT, DELETE ON public.usage_event_journal TO probectl_provider;

-- The database fence is the outermost erasure boundary even if an ingest
-- caller accidentally omits the Go writer fence (docs/guardrails.md G7-1).
DROP TRIGGER IF EXISTS tenant_write_fence ON public.usage_event_journal;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON public.usage_event_journal
    FOR EACH ROW EXECUTE FUNCTION public.probectl_enforce_tenant_write_fence();
ALTER TABLE public.usage_event_journal ENABLE ALWAYS TRIGGER tenant_write_fence;
