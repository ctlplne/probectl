-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Durable, bounded evidence for the owned-vantage coverage and cadence views.
-- The writer verifies the agent and exact test in the caller's tenant before
-- insertion. Every table is tenant-owned from creation and the write fence
-- rejects offboarding/deleted tenants even if a broker redelivers an old row.
CREATE TABLE IF NOT EXISTS public.coverage_evidence_state (
    tenant_id uuid PRIMARY KEY REFERENCES public.tenants(id) ON DELETE CASCADE,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    recent_count integer NOT NULL DEFAULT 0 CHECK (recent_count >= 0),
    recent_evicted_through timestamptz,
    latest_truncated boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS public.coverage_evidence_latest (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    test_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    probe_family text NOT NULL CHECK (octet_length(probe_family) BETWEEN 1 AND 64),
    target text NOT NULL CHECK (octet_length(target) <= 2048),
    observed_at timestamptz NOT NULL,
    result_id text NOT NULL CHECK (octet_length(result_id) BETWEEN 1 AND 128),
    interval_seconds text NOT NULL CHECK (octet_length(interval_seconds) <= 32),
    PRIMARY KEY (tenant_id, test_id, agent_id)
);
CREATE INDEX IF NOT EXISTS coverage_evidence_latest_tenant_age
    ON public.coverage_evidence_latest (tenant_id, observed_at, test_id, agent_id);

CREATE TABLE IF NOT EXISTS public.coverage_evidence_recent (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    result_id text NOT NULL CHECK (octet_length(result_id) BETWEEN 1 AND 128),
    test_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    probe_family text NOT NULL CHECK (octet_length(probe_family) BETWEEN 1 AND 64),
    target text NOT NULL CHECK (octet_length(target) <= 2048),
    observed_at timestamptz NOT NULL,
    interval_seconds text NOT NULL CHECK (octet_length(interval_seconds) <= 32),
    PRIMARY KEY (tenant_id, result_id)
);
CREATE INDEX IF NOT EXISTS coverage_evidence_recent_tenant_age
    ON public.coverage_evidence_recent (tenant_id, observed_at, result_id);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['coverage_evidence_state', 'coverage_evidence_latest', 'coverage_evidence_recent'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON public.%I', t);
        EXECUTE format($policy$
            CREATE POLICY tenant_isolation ON public.%I
                USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
        $policy$, t);
        EXECUTE format('DROP TRIGGER IF EXISTS tenant_write_fence ON public.%I', t);
        EXECUTE format('CREATE TRIGGER tenant_write_fence BEFORE INSERT OR UPDATE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.probectl_enforce_tenant_write_fence()', t);
        EXECUTE format('ALTER TABLE public.%I ENABLE ALWAYS TRIGGER tenant_write_fence', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO probectl_app', t);
    END LOOP;
END $$;
