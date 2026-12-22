-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The usage journal (0284) kept one row for every event ever counted. Rows now
-- go after seven days. A broker numbers its records in order, so one checkpoint
-- for each lane replaces the rows that went: an event at or below it was
-- counted. Its time tells a replay from a new record of a topic that was made
-- anew and started counting from zero.
ALTER TABLE public.usage_event_journal ADD COLUMN IF NOT EXISTS source text;
ALTER TABLE public.usage_event_journal ADD COLUMN IF NOT EXISTS position bigint;

CREATE TABLE IF NOT EXISTS public.usage_event_checkpoints (
    tenant_id  uuid        NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    source     text        NOT NULL CHECK (source <> ''),
    position   bigint      NOT NULL CHECK (position >= 0),
    counted_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, source)
);
ALTER TABLE public.usage_event_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_event_checkpoints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON public.usage_event_checkpoints;
CREATE POLICY tenant_isolation ON public.usage_event_checkpoints
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
REVOKE ALL ON public.usage_event_checkpoints FROM PUBLIC, probectl_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.usage_event_checkpoints TO probectl_provider;

DROP TRIGGER IF EXISTS tenant_write_fence ON public.usage_event_checkpoints;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON public.usage_event_checkpoints
    FOR EACH ROW EXECUTE FUNCTION public.probectl_enforce_tenant_write_fence();
ALTER TABLE public.usage_event_checkpoints ENABLE ALWAYS TRIGGER tenant_write_fence;
