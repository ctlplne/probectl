-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A tag created before its key became a native flow field makes the tenant's
-- whole tag vocabulary unreadable. Rename each such key to tag_<key> (with _2,
-- _3 and so on when that is taken): the tag keeps its ID, so its rules and
-- assignments follow, and the old name stays readable in the new one. Then
-- validate the check that migration 0281 added for new writes only.
--
-- Rows are read and written under the owning tenant's scope, as FORCE RLS
-- requires. A tenant whose writes are fenced for erasure is left alone; its table
-- stays unvalidated until those rows are gone.
DO $reserved_tag_keys$
DECLARE
    target record;
    tenant record;
    bad record;
    predicate text;
    renamed text;
    taken boolean;
    attempt integer;
    refused boolean;
    previous_tenant text := current_setting('probectl.tenant_id', true);
BEGIN
    FOR target IN
        SELECT 'public'::text AS schema_name
        UNION ALL
        SELECT nspname FROM pg_namespace WHERE nspname ~ '^t_[0-9a-f]{32}$'
    LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO predicate FROM pg_constraint
         WHERE conrelid = to_regclass(format('%I.tenant_tag_definitions', target.schema_name))
           AND conname = 'tenant_tag_definitions_reserved_v2_check' AND NOT convalidated;
        IF predicate IS NULL THEN
            CONTINUE;
        END IF;
        refused := false;
        FOR tenant IN
            SELECT id, status IN ('active', 'suspended') AND audit_write_fenced_at IS NULL AS writable
              FROM public.tenants
             WHERE target.schema_name IN ('public', 't_' || replace(id::text, '-', ''))
             ORDER BY id
        LOOP
            PERFORM set_config('probectl.tenant_id', tenant.id::text, true);
            FOR bad IN EXECUTE format('SELECT id, key FROM %I.tenant_tag_definitions WHERE tenant_id = $1 AND NOT (%s) ORDER BY key',
                                      target.schema_name, predicate) USING tenant.id
            LOOP
                IF NOT tenant.writable THEN
                    refused := true;
                    CONTINUE;
                END IF;
                attempt := 1;
                LOOP
                    renamed := 'tag_' || bad.key || CASE WHEN attempt = 1 THEN '' ELSE '_' || attempt END;
                    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.tenant_tag_definitions WHERE tenant_id = $1 AND key = $2)', target.schema_name)
                       INTO taken USING tenant.id, renamed;
                    EXIT WHEN NOT taken;
                    attempt := attempt + 1;
                END LOOP;
                EXECUTE format('UPDATE %I.tenant_tag_definitions SET key = $3 WHERE tenant_id = $1 AND id = $2', target.schema_name)
                  USING tenant.id, bad.id, renamed;
                RAISE NOTICE 'tenant % tag % renamed from % to %: the old key is now a native flow field', tenant.id, bad.id, bad.key, renamed;
            END LOOP;
        END LOOP;
        PERFORM set_config('probectl.tenant_id', COALESCE(previous_tenant, ''), true);
        IF refused THEN
            RAISE NOTICE '%.tenant_tag_definitions keeps its reserved-key check unvalidated: a tenant being erased still has such a tag', target.schema_name;
            CONTINUE;
        END IF;
        EXECUTE format('ALTER TABLE %I.tenant_tag_definitions VALIDATE CONSTRAINT tenant_tag_definitions_reserved_v2_check', target.schema_name);
    END LOOP;
END
$reserved_tag_keys$;
