-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Which shared public data an administrator turned on in the console. The data is
-- fetched once for the whole server and belongs to nobody, so the choice belongs to
-- the server too and carries no tenant. Only an install that hosts one tenant may
-- change it there; the API enforces that.
CREATE TABLE IF NOT EXISTS public.public_data_sources (
    source     text        PRIMARY KEY CHECK (source IN ('networks','outages','routes','route-origins','threats')),
    enabled    boolean     NOT NULL,
    changed_by text        NOT NULL CHECK (length(changed_by) BETWEEN 1 AND 320),
    changed_at timestamptz NOT NULL DEFAULT now()
);
-- Older migrations set default privileges for the application roles. Strip those
-- before granting what the control plane needs.
REVOKE ALL ON public.public_data_sources FROM PUBLIC, probectl_app, probectl_provider;
GRANT SELECT, INSERT, UPDATE ON public.public_data_sources TO probectl_app;

-- What to say about a watched prefix besides how many networks see it: which
-- networks may announce it, whether to say so when another one does, and whether to
-- say so when an announcement breaks the signed route origins. findings holds what is
-- wrong right now, so that a lasting problem is reported once. nearby holds the routes
-- around and inside the prefix, which explain a prefix that has no route of its own.
-- lock-ok: additive columns with constant defaults.
SET LOCAL lock_timeout = '5s';
DO $watched_prefix_origins$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'bgp_visibility_monitors' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.bgp_visibility_monitors
            ADD COLUMN IF NOT EXISTS expected_origins bigint[] NOT NULL DEFAULT ''{}'',
            ADD COLUMN IF NOT EXISTS alert_on_origin boolean NOT NULL DEFAULT false,
            ADD COLUMN IF NOT EXISTS alert_on_rpki_invalid boolean NOT NULL DEFAULT false,
            ADD COLUMN IF NOT EXISTS findings jsonb,
            ADD COLUMN IF NOT EXISTS nearby jsonb', target.schema_name);
    END LOOP;
END;
$watched_prefix_origins$;
