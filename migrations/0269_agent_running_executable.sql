-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Keep a gRPC agent's self-measured executable digest on its existing
-- RLS-scoped registry row, including already provisioned silos, so a staged
-- rollout can verify the code a wave member runs. Agents that never report a
-- measurement keep NULL and fail rollout verification closed.
-- lock-ok: additive nullable column with no default. The inline check admits NULL.
SET LOCAL lock_timeout = '5s';
DO $running_executable$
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
        EXECUTE format('ALTER TABLE %I.agents ADD COLUMN IF NOT EXISTS running_executable jsonb
            CONSTRAINT agents_running_executable_shape CHECK (
                running_executable IS NULL OR (
                    jsonb_typeof(running_executable) = ''object'' AND octet_length(running_executable::text) <= 256
                )
            )', target.schema_name);
    END LOOP;
END;
$running_executable$;
