-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Until v0.7.16 each edit of an alert rule cut its threshold down to a whole number. The default rule "Packets lost"
-- asked for 0 or more from then on, which is true of every test. Nothing else makes such a rule, so it gets its
-- threshold back. Other rules may have lost a part of theirs, and only the people who wrote them know which.
--
-- Rows are written under the scope of the tenant that owns them, as FORCE RLS requires, and in the schema of a tenant
-- that has one of its own. A tenant that is being erased is left alone: its rows may not be written any more.
DO $lost_packets$
DECLARE
    target record;
    tenant record;
    previous_tenant text := current_setting('probectl.tenant_id', true);
BEGIN
    FOR target IN
        SELECT n.nspname AS schema_name
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relname = 'alert_rules' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        FOR tenant IN
            SELECT id FROM public.tenants
             WHERE target.schema_name IN ('public', 't_' || replace(id::text, '-', ''))
               AND status IN ('active', 'suspended') AND audit_write_fenced_at IS NULL
        LOOP
            PERFORM set_config('probectl.tenant_id', tenant.id::text, true);
            EXECUTE format('UPDATE %I.alert_rules SET threshold = 0.05, updated_at = now()
                WHERE tenant_id = $1 AND name = ''Packets lost'' AND metric = ''probectl_probe_recent_loss_ratio''
                  AND type = ''threshold'' AND comparison = ''gte'' AND threshold = 0', target.schema_name) USING tenant.id;
        END LOOP;
    END LOOP;
    PERFORM set_config('probectl.tenant_id', COALESCE(previous_tenant, ''), true);
END
$lost_packets$;
