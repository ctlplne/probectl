-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Agent-to-agent tests: every agent reports the address other agents probe to
-- reach it, and the signed test bundle carries the addresses of the agents its
-- agent tests name. The address sits on the RLS-scoped registry row,
-- including already provisioned silos, so one tenant's agents never learn
-- another tenant's addresses. Agents that never report one keep NULL, and the
-- agents that would probe them refuse the test until they do.
-- lock-ok: additive nullable column with no default. The inline check admits NULL.
SET LOCAL lock_timeout = '5s';
DO $advertise_address$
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
        EXECUTE format('ALTER TABLE %I.agents ADD COLUMN IF NOT EXISTS advertise_address text
            CONSTRAINT agents_advertise_address_shape CHECK (
                advertise_address IS NULL OR (
                    octet_length(advertise_address) BETWEEN 1 AND 253
                    AND advertise_address !~ ''[[:space:][:cntrl:]]''
                )
            )', target.schema_name);
    END LOOP;
END;
$advertise_address$;
