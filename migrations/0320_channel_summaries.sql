-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A notification channel can also get a summary of the tenant's network: every day,
-- every week or every month, at 8 in the morning of summary_zone. It is read with the
-- rights that summary_by, who asked for it, has when it is sent.
-- lock-ok: additive columns; every default is a constant, so no table is rewritten.
SET LOCAL lock_timeout = '5s';
DO $channel_summaries$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'notification_channels' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.notification_channels ADD COLUMN IF NOT EXISTS summary text NOT NULL DEFAULT ''none''
            CHECK (summary IN (''none'', ''daily'', ''weekly'', ''monthly''))', target.schema_name);
        EXECUTE format('ALTER TABLE %I.notification_channels ADD COLUMN IF NOT EXISTS summary_zone text NOT NULL DEFAULT ''UTC''
            CHECK (length(summary_zone) BETWEEN 1 AND 64)', target.schema_name);
        EXECUTE format('ALTER TABLE %I.notification_channels ADD COLUMN IF NOT EXISTS summary_by text NOT NULL DEFAULT ''''', target.schema_name);
        EXECUTE format('ALTER TABLE %I.notification_channels ADD COLUMN IF NOT EXISTS summary_next_at timestamptz', target.schema_name);
        EXECUTE format('ALTER TABLE %I.notification_channels ADD COLUMN IF NOT EXISTS summary_sent_at timestamptz', target.schema_name);
    END LOOP;
END;
$channel_summaries$;
