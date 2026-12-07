-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Keep a Halo absolute-quantity attempt until its exact audit result commits.
-- A lost vendor response must be recoverable across process restarts and
-- audit retention; one pending claim per tenant is enough for this worker.
CREATE TABLE IF NOT EXISTS public.psa_halo_sync_pending (
    tenant_id uuid PRIMARY KEY REFERENCES public.tenants(id) ON DELETE CASCADE,
    requested_seq bigint NOT NULL CHECK (requested_seq > 0),
    desired_devices bigint NOT NULL CHECK (desired_devices BETWEEN 0 AND 2147483647),
    desired_agents bigint NOT NULL CHECK (desired_agents BETWEEN 0 AND 2147483647),
    customer_id integer NOT NULL CHECK (customer_id > 0),
    devices_subscription_id integer NOT NULL CHECK (devices_subscription_id > 0),
    agents_subscription_id integer NOT NULL CHECK (agents_subscription_id > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (devices_subscription_id <> agents_subscription_id)
);

ALTER TABLE public.psa_halo_sync_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.psa_halo_sync_pending FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON public.psa_halo_sync_pending;
CREATE POLICY tenant_isolation ON public.psa_halo_sync_pending
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);

DROP TRIGGER IF EXISTS tenant_write_fence ON public.psa_halo_sync_pending;
CREATE TRIGGER tenant_write_fence BEFORE INSERT ON public.psa_halo_sync_pending
    FOR EACH ROW EXECUTE FUNCTION public.probectl_enforce_tenant_write_fence();
ALTER TABLE public.psa_halo_sync_pending ENABLE ALWAYS TRIGGER tenant_write_fence;
REVOKE ALL ON public.psa_halo_sync_pending FROM probectl_app, probectl_provider;
GRANT SELECT, INSERT, DELETE ON public.psa_halo_sync_pending TO probectl_app;
