// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import "strings"

// nmsImportLivePlan brings a silo's import checks to the public shape of
// migrations 0297 and 0313: a PRTG or Orion source may hold a fetch
// configuration, a live plan may read the probes list, and a list capture step
// may carry its offset cursor. CREATE TABLE LIKE copies a check as it stood when the silo
// was provisioned, so an older silo still refuses those writes until this
// runs. Each block replaces a check only while it lacks the new shape, so the
// plan is idempotent for both provision and catch-up.
func nmsImportLivePlan(schema string, tables []string) []string {
	owned := map[string]bool{}
	for _, table := range TenantOwned(tables) {
		owned[table] = true
	}
	table := func(name string) (string, string) {
		child := quoteIdent(schema) + "." + quoteIdent(name)
		return child, quoteLiteral(child)
	}
	var plan []string
	if owned["nms_import_sources"] {
		child, literal := table("nms_import_sources")
		plan = append(plan, strings.NewReplacer("{t}", child, "{l}", literal).Replace(`DO $prtg_source_silo$ BEGIN
IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid={l}::regclass
  AND conname='nms_import_sources_fetch_shape_check'
  AND pg_get_constraintdef(oid) LIKE '%orion%') THEN
  ALTER TABLE {t} DROP CONSTRAINT IF EXISTS nms_import_sources_fetch_shape_check;
  ALTER TABLE {t} ADD CONSTRAINT nms_import_sources_fetch_shape_check CHECK (
    config_version >= 0 AND (
      (https_origin IS NULL AND credential_ref IS NULL AND NOT fetch_enabled)
      OR (source_kind IN ('librenms', 'prtg', 'orion') AND https_origin IS NOT NULL
          AND credential_ref IS NOT NULL AND config_version > 0
          AND octet_length(https_origin) BETWEEN 9 AND 1024
          AND https_origin LIKE 'https://%'
          AND https_origin !~ '[@?#[:space:]]'
          AND octet_length(credential_ref) BETWEEN 1 AND 512
          AND credential_ref ~ '^(vault|cyberark|aws|azure|gcp):'))) NOT VALID;
END IF;
END $prtg_source_silo$`))
	}
	if owned["nms_import_plans"] {
		child, literal := table("nms_import_plans")
		plan = append(plan, strings.NewReplacer("{t}", child, "{l}", literal).Replace(`DO $prtg_cursor_silo$ BEGIN
IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid={l}::regclass
  AND conname='nms_import_plans_capture_cursor_check'
  AND pg_get_constraintdef(oid) LIKE '%verify_probes%') THEN
  ALTER TABLE {t} DROP CONSTRAINT IF EXISTS nms_import_plans_capture_cursor_check;
  ALTER TABLE {t} ADD CONSTRAINT nms_import_plans_capture_cursor_check CHECK (
    capture_stage IN ('devices', 'locations', 'groups', 'memberships', 'rules', 'probes',
                      'verify_devices', 'verify_locations', 'verify_groups',
                      'verify_memberships', 'verify_rules', 'verify_probes', 'complete')
    AND (capture_group_cursor = '' OR
         (capture_group_cursor ~ '^[1-9][0-9]*$' AND octet_length(capture_group_cursor) <= 20))
    AND capture_start_page >= 0 AND capture_start_row >= 0
    AND (capture_lease_hash IS NULL) = (capture_lease_until IS NULL)
    AND (capture_lease_hash IS NULL OR capture_lease_hash ~ '^[0-9a-f]{64}$')) NOT VALID;
END IF;
END $prtg_cursor_silo$`))
	}
	if owned["nms_import_capture_steps"] {
		child, literal := table("nms_import_capture_steps")
		plan = append(plan, strings.NewReplacer("{t}", child, "{l}", literal).Replace(`DO $prtg_steps_silo$
DECLARE old_check name;
BEGIN
IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid={l}::regclass
  AND conname='nms_import_capture_steps_resource_kind_check'
  AND pg_get_constraintdef(oid) LIKE '%probes%') THEN
  ALTER TABLE {t} DROP CONSTRAINT IF EXISTS nms_import_capture_steps_resource_kind_check;
  ALTER TABLE {t} ADD CONSTRAINT nms_import_capture_steps_resource_kind_check CHECK
    (resource_kind IN ('devices', 'locations', 'groups', 'memberships', 'rules', 'probes')) NOT VALID;
END IF;
FOR old_check IN SELECT conname FROM pg_constraint WHERE conrelid={l}::regclass AND contype='c'
  AND pg_get_constraintdef(oid) LIKE '%(resource_kind = ''memberships''::text) = (group_external_id <> ''''::text)%'
LOOP
  EXECUTE format('ALTER TABLE {t} DROP CONSTRAINT %I', old_check);
END LOOP;
IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid={l}::regclass
  AND conname='nms_import_capture_steps_membership_cursor_check') THEN
  ALTER TABLE {t} ADD CONSTRAINT nms_import_capture_steps_membership_cursor_check
    CHECK (resource_kind <> 'memberships' OR group_external_id <> '') NOT VALID;
END IF;
END $prtg_steps_silo$`))
	}
	return plan
}
