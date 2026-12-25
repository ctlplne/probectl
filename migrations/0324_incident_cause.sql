-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- What the signals of an incident have in common although they are about different
-- targets: the line of one office, the way between two, the name service or a network.
-- cause_key names it ('place:<agent id>', 'between:<agent id>|<agent id>', 'names:',
-- 'network:<prefix>'), cause_summary says in words what shows it. Both are empty for an
-- incident about one target.
-- lock-ok: additive columns; the default is a constant, so no table is rewritten.
SET LOCAL lock_timeout = '5s';
DO $incident_cause$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'incidents' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.incidents ADD COLUMN IF NOT EXISTS cause_key text NOT NULL DEFAULT ''''', target.schema_name);
        EXECUTE format('ALTER TABLE %I.incidents ADD COLUMN IF NOT EXISTS cause_summary text NOT NULL DEFAULT ''''', target.schema_name);
    END LOOP;
END;
$incident_cause$;
