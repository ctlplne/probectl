// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package silo

import (
	"slices"
	"strings"
)

// flowRefusedSendersPlan brings a silo's flow receipt checks to the public
// shape of migration 0299, which lets a collector report a sender it refused.
// CREATE TABLE LIKE copies a check as it stood when the silo was provisioned,
// so an older silo would refuse those receipts and hold up its receipt lane.
// The new checks are copied from the public table, so the two cannot drift.
func flowRefusedSendersPlan(schema string, tables []string) []string {
	const table = "flow_ingest_quality_receipts"
	if !slices.Contains(TenantOwned(tables), table) {
		return nil
	}
	child := quoteIdent(schema) + "." + quoteIdent(table)
	return []string{strings.NewReplacer("{t}", child, "{l}", quoteLiteral(child)).Replace(`DO $refused_senders_silo$
DECLARE entry record;
BEGIN
IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid={l}::regclass
  AND conname='flow_ingest_quality_receipts_matrix_check') THEN
  FOR entry IN SELECT conname FROM pg_constraint WHERE conrelid={l}::regclass AND contype='c'
    AND (conname IN ('flow_ingest_quality_receipts_state_check',
                     'flow_ingest_quality_receipts_reason_check',
                     'flow_ingest_quality_receipts_next_action_check')
         OR pg_get_constraintdef(oid) LIKE '%waiting_for_templates%')
  LOOP
    EXECUTE format('ALTER TABLE {t} DROP CONSTRAINT %I', entry.conname);
  END LOOP;
  FOR entry IN SELECT conname, pg_get_constraintdef(oid) AS definition FROM pg_constraint
    WHERE conrelid='public.flow_ingest_quality_receipts'::regclass AND contype='c'
    AND conname IN ('flow_ingest_quality_receipts_state_check',
                    'flow_ingest_quality_receipts_reason_check',
                    'flow_ingest_quality_receipts_next_action_check',
                    'flow_ingest_quality_receipts_matrix_check')
  LOOP
    EXECUTE format('ALTER TABLE {t} ADD CONSTRAINT %I %s', entry.conname, entry.definition);
  END LOOP;
END IF;
END $refused_senders_silo$`)}
}
