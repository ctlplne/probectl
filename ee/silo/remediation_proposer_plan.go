// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"fmt"
	"slices"
)

// CREATE TABLE LIKE does not copy triggers. Install the same tenant-bound
// immutable proposer fence on both provision and catch-up physical silos.
func remediationProposerPlan(schema string, tables []string) []string {
	if !slices.Contains(TenantOwned(tables), "remediation_proposals") {
		return nil
	}
	child := quoteIdent(schema) + `."remediation_proposals"`
	return []string{fmt.Sprintf(`DO $remediation_proposer_silo$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute
        WHERE attrelid=%[1]s::regclass AND attname='proposed_user_id' AND NOT attisdropped) THEN
        RAISE EXCEPTION 'silo remediation proposal missing proposer column';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger
        WHERE tgrelid=%[1]s::regclass AND tgname='remediation_proposer_fence' AND NOT tgisinternal) THEN
        CREATE TRIGGER remediation_proposer_fence
            BEFORE INSERT OR UPDATE OF tenant_id, proposed_user_id, state
            ON %[2]s FOR EACH ROW
            EXECUTE FUNCTION public.probectl_remediation_proposer_fence();
    END IF;
    ALTER TABLE %[2]s ENABLE ALWAYS TRIGGER remediation_proposer_fence;
END
$remediation_proposer_silo$`, quoteLiteral(child), child)}
}
