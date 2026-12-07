// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import "fmt"

// New silos copy the current public CHECK with LIKE; old physical silos need
// the same storage guard on catch-up after migration 0281. An older database
// without that migration leaves the plan unchanged until it is applied.
func tagNativeKeyConstraintPlan(schema string) []string {
	child := quoteIdent(schema) + `."tenant_tag_definitions"`
	return []string{fmt.Sprintf(`DO $tag_native_key_silo$
DECLARE definition text;
BEGIN
    SELECT pg_get_constraintdef(oid) INTO definition FROM pg_constraint
    WHERE conrelid='public.tenant_tag_definitions'::regclass
      AND conname='tenant_tag_definitions_reserved_v2_check';
    IF definition IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid=%s::regclass
          AND conname='tenant_tag_definitions_reserved_v2_check') THEN
        EXECUTE 'ALTER TABLE ' || %s ||
            ' ADD CONSTRAINT tenant_tag_definitions_reserved_v2_check ' || definition;
    END IF;
END
$tag_native_key_silo$`, quoteLiteral(child), quoteLiteral(child))}
}
