-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- An incident ends by itself once everything in it is over. resolution says how it
-- ended: 'person', 'alerts_over' (every alert in it stopped) or 'quiet' (nothing new
-- for the quiet time); empty for an incident that is open or was closed before this.
-- reopened_at keeps an incident that a person opened again open until something new
-- happens in it or a person closes it. running_since says since when the alert rules of
-- a tenant are judged without a break: right after a restart nothing fires yet, and that
-- must not end an incident.
-- lock-ok: additive columns; the default is a constant, so no table is rewritten.
SET LOCAL lock_timeout = '5s';
DO $incident_endings$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name, c.relname AS table_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname IN ('incidents', 'alert_evaluator_status') AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        IF target.table_name = 'incidents' THEN
            EXECUTE format('ALTER TABLE %I.incidents ADD COLUMN IF NOT EXISTS resolution text NOT NULL DEFAULT ''''', target.schema_name);
            EXECUTE format('ALTER TABLE %I.incidents ADD COLUMN IF NOT EXISTS reopened_at timestamptz', target.schema_name);
        ELSE
            EXECUTE format('ALTER TABLE %I.alert_evaluator_status ADD COLUMN IF NOT EXISTS running_since timestamptz', target.schema_name);
        END IF;
    END LOOP;
END;
$incident_endings$;
