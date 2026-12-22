-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Streaming telemetry (gNMI) for a device that was added from a scan: the name of
-- the credential on its collector and the port. The collector then subscribes to
-- the interface counters besides polling the device. Never a secret.
-- lock-ok: additive nullable column with no default.
SET LOCAL lock_timeout = '5s';
DO $device_streaming$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'device_discovery_results' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.device_discovery_results ADD COLUMN IF NOT EXISTS stream jsonb', target.schema_name);
    END LOOP;
END;
$device_streaming$;
