-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Read-only preflight: the tags that migration 0309 will rename, because their
-- key became a native flow field after they were made. Run as the migration
-- login, which can inspect both pooled and physical-silo tenant tables. The
-- checked expression comes from the installed constraint, so this inventory
-- cannot drift from the exact vocabulary PostgreSQL enforces on new writes.
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
DO $check_tag_native_keys$
DECLARE
    target record;
    bad record;
    predicate text;
    count_bad bigint;
    total_bad bigint := 0;
    unchecked integer := 0;
    is_validated boolean;
BEGIN
    FOR target IN
        SELECT 'public'::text AS schema_name
        UNION ALL
        SELECT nspname FROM pg_namespace WHERE nspname ~ '^t_[0-9a-f]{32}$'
    LOOP
        IF to_regclass(format('%I.tenant_tag_definitions', target.schema_name)) IS NULL THEN
            IF target.schema_name = 'public' THEN
                RAISE EXCEPTION 'public.tenant_tag_definitions is missing';
            END IF;
            CONTINUE;
        END IF;
        SELECT pg_get_expr(conbin, conrelid), convalidated
          INTO predicate, is_validated
          FROM pg_constraint
         WHERE conrelid = to_regclass(format('%I.tenant_tag_definitions', target.schema_name))
           AND conname = 'tenant_tag_definitions_reserved_v2_check';
        IF predicate IS NULL THEN
            RAISE EXCEPTION '%.tenant_tag_definitions lacks the migration 0281 reserved-key check', target.schema_name;
        END IF;
        IF NOT is_validated THEN
            unchecked := unchecked + 1;
        END IF;
        EXECUTE format('SELECT count(*) FROM %I.tenant_tag_definitions WHERE NOT (%s)',
                       target.schema_name, predicate) INTO count_bad;
        IF count_bad > 0 THEN
            total_bad := total_bad + count_bad;
            RAISE WARNING '%.tenant_tag_definitions has % legacy reserved-key row(s)', target.schema_name, count_bad;
            FOR bad IN EXECUTE format('SELECT tenant_id::text, id::text, key FROM %I.tenant_tag_definitions WHERE NOT (%s) ORDER BY tenant_id, key, id LIMIT 20',
                                      target.schema_name, predicate)
            LOOP
                RAISE NOTICE 'schema=% tenant_id=% tag_id=% key=%', target.schema_name, bad.tenant_id, bad.id, bad.key;
            END LOOP;
        END IF;
    END LOOP;
    IF total_bad > 0 THEN
        RAISE EXCEPTION '% legacy reserved-key tag row(s) require tenant-scoped rename before validation', total_bad;
    END IF;
    RAISE NOTICE 'reserved-tag preflight clear; % constraint(s) await later validation', unchecked;
END
$check_tag_native_keys$;
COMMIT;
