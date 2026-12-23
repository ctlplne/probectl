-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The address that a tenant's people sign in at, as its admin gave it. Its SAML
-- provider is told to send people back there. Empty means the operator's
-- PROBECTL_SAML_BASE_URL, which goes first where it is set.
-- lock-ok: an additive column; its default is a constant, so no table is rewritten.
SET LOCAL lock_timeout = '5s';
DO $saml_address$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'tenant_saml_settings' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('ALTER TABLE %I.tenant_saml_settings ADD COLUMN IF NOT EXISTS base_url text NOT NULL DEFAULT ''''
            CHECK (length(base_url) <= 512)', target.schema_name);
    END LOOP;
END;
$saml_address$;
