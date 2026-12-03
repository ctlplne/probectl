-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Record on the RLS-scoped registry row which collector plane a row was
-- registered for through collector registration, including already
-- provisioned silos. A staged rollout that names an agent executable leaves
-- these rows out, because they do not run that binary. Rows registered before
-- this migration keep NULL and stay rollout members until they register again.
-- lock-ok: additive nullable column with no default. The inline check admits NULL.
SET LOCAL lock_timeout = '5s';
DO $collector_plane$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'agents' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.agents ADD COLUMN IF NOT EXISTS collector_plane text
            CONSTRAINT agents_collector_plane_known CHECK (
                collector_plane IS NULL OR collector_plane IN (''bgp'', ''bmp'', ''flow'', ''device'', ''ebpf'', ''endpoint'')
            )', target.schema_name);
    END LOOP;
END;
$collector_plane$;
