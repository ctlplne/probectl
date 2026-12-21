-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- PRTG live import (FX-48, F18). A tenant configures a PRTG Network Monitor
-- source the way it configures a LibreNMS one: an approved HTTPS origin and a
-- reference inside its deployment-owned secret namespace. A live plan reads
-- PRTG API v2's device, group and probe lists one page at a time; the plan's
-- capture cursor and a list's capture step carry that list's next offset
-- ('' is offset 0), so a non-membership step may now hold a cursor.
-- NOT VALID checks cover new writes immediately without scanning old rows.

-- lock-ok: replaces an existing check with an additive superset in one
-- transaction. The new NOT VALID check avoids an existing row scan.
ALTER TABLE nms_import_sources
    DROP CONSTRAINT IF EXISTS nms_import_sources_fetch_shape_check;
ALTER TABLE nms_import_sources
    ADD CONSTRAINT nms_import_sources_fetch_shape_check CHECK (
        config_version >= 0 AND (
            (https_origin IS NULL AND credential_ref IS NULL AND NOT fetch_enabled)
            OR (
                source_kind IN ('librenms', 'prtg') AND https_origin IS NOT NULL
                AND credential_ref IS NOT NULL AND config_version > 0
                AND octet_length(https_origin) BETWEEN 9 AND 1024
                AND https_origin LIKE 'https://%'
                AND https_origin !~ '[@?#[:space:]]'
                AND octet_length(credential_ref) BETWEEN 1 AND 512
                AND credential_ref ~ '^(vault|cyberark|aws|azure|gcp):'
            )
        )
    ) NOT VALID;

-- lock-ok: replaces an existing check with an additive superset in one
-- transaction. The new NOT VALID check avoids an existing row scan.
ALTER TABLE nms_import_plans
    DROP CONSTRAINT IF EXISTS nms_import_plans_capture_cursor_check;
ALTER TABLE nms_import_plans
    ADD CONSTRAINT nms_import_plans_capture_cursor_check CHECK (
        capture_stage IN ('devices', 'locations', 'groups', 'memberships',
                          'rules', 'probes', 'verify_devices', 'verify_locations',
                          'verify_groups', 'verify_memberships', 'verify_rules',
                          'verify_probes', 'complete')
        AND (capture_group_cursor = '' OR
             (capture_group_cursor ~ '^[1-9][0-9]*$'
              AND octet_length(capture_group_cursor) <= 20))
        AND capture_start_page >= 0 AND capture_start_row >= 0
        AND (capture_lease_hash IS NULL) = (capture_lease_until IS NULL)
        AND (capture_lease_hash IS NULL OR
             capture_lease_hash ~ '^[0-9a-f]{64}$')
    ) NOT VALID;

-- lock-ok: replaces an existing check with an additive superset in one
-- transaction. The new NOT VALID check avoids an existing row scan.
ALTER TABLE nms_import_capture_steps
    DROP CONSTRAINT IF EXISTS nms_import_capture_steps_resource_kind_check;
ALTER TABLE nms_import_capture_steps
    ADD CONSTRAINT nms_import_capture_steps_resource_kind_check CHECK
        (resource_kind IN ('devices', 'locations', 'groups', 'memberships', 'rules', 'probes')) NOT VALID;

-- The unnamed rule that a step holds a cursor exactly when it is a membership
-- step: a membership step still needs its group, and a list step may now hold
-- its offset. It is found by its definition, because its generated name
-- depends on the table's other unnamed checks.
DO $prtg_step_cursor$
DECLARE
    old_check name;
BEGIN
    FOR old_check IN
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'nms_import_capture_steps'::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%(resource_kind = ''memberships''::text) = (group_external_id <> ''''::text)%'
    LOOP
        -- lock-ok: drops a check on the small capture-step table.
        EXECUTE format('ALTER TABLE nms_import_capture_steps DROP CONSTRAINT %I', old_check);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'nms_import_capture_steps'::regclass
                     AND conname = 'nms_import_capture_steps_membership_cursor_check') THEN
        -- lock-ok: additive NOT VALID check on the small capture-step table.
        ALTER TABLE nms_import_capture_steps
            ADD CONSTRAINT nms_import_capture_steps_membership_cursor_check
            CHECK (resource_kind <> 'memberships' OR group_external_id <> '') NOT VALID;
    END IF;
END $prtg_step_cursor$;
