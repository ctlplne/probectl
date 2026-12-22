-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A flow collector turns away a sender whose address is in none of its
-- allowed_sources. It now reports that address and a packet count, so the
-- operator can see what to allow: state 'refused' beside healthy, degraded and
-- stale. Never decoded, and forgotten within minutes.
-- NOT VALID checks cover new writes at once without scanning existing rows.

-- lock-ok: replaces existing checks with additive supersets on a small table
-- of current receipts (at most 4096 rows per tenant), in one transaction.
ALTER TABLE flow_ingest_quality_receipts
    DROP CONSTRAINT IF EXISTS flow_ingest_quality_receipts_state_check;
ALTER TABLE flow_ingest_quality_receipts
    ADD CONSTRAINT flow_ingest_quality_receipts_state_check
    CHECK (state IN ('healthy', 'degraded', 'stale', 'refused')) NOT VALID;

-- lock-ok: same table and transaction as above.
ALTER TABLE flow_ingest_quality_receipts
    DROP CONSTRAINT IF EXISTS flow_ingest_quality_receipts_reason_check;
ALTER TABLE flow_ingest_quality_receipts
    ADD CONSTRAINT flow_ingest_quality_receipts_reason_check CHECK (reason IN (
      'receiving_valid_records', 'waiting_for_templates', 'template_missing',
      'decode_errors', 'queue_loss', 'emit_loss', 'no_valid_records',
      'no_recent_packets', 'sender_not_allowed'
    )) NOT VALID;

-- lock-ok: same table and transaction as above.
ALTER TABLE flow_ingest_quality_receipts
    DROP CONSTRAINT IF EXISTS flow_ingest_quality_receipts_next_action_check;
ALTER TABLE flow_ingest_quality_receipts
    ADD CONSTRAINT flow_ingest_quality_receipts_next_action_check CHECK (next_action IN (
      'continue_monitoring', 'verify_exporter_templates',
      'verify_exporter_protocol', 'reduce_local_ingest_pressure',
      'verify_local_bus_delivery', 'verify_exporter_delivery',
      'add_sender_to_allowed_sources'
    )) NOT VALID;

-- The matrix that ties state, reason, action and counters together was unnamed
-- in 0068. Find it by what it says, keep it whole for the three older states,
-- and give refused senders a rule of their own.
DO $refused_senders$
DECLARE old_check name;
BEGIN
    FOR old_check IN
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'flow_ingest_quality_receipts'::regclass AND contype = 'c'
           AND conname <> 'flow_ingest_quality_receipts_matrix_check'
           AND pg_get_constraintdef(oid) LIKE '%waiting_for_templates%'
           AND pg_get_constraintdef(oid) LIKE '%emit_dropped_records%'
    LOOP
        -- lock-ok: same table and transaction as above.
        EXECUTE format('ALTER TABLE flow_ingest_quality_receipts DROP CONSTRAINT %I', old_check);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'flow_ingest_quality_receipts'::regclass
                      AND conname = 'flow_ingest_quality_receipts_matrix_check') THEN
        -- lock-ok: additive NOT VALID check on the same small table.
        ALTER TABLE flow_ingest_quality_receipts
            ADD CONSTRAINT flow_ingest_quality_receipts_matrix_check CHECK (
      (state = 'healthy'
       AND reason = 'receiving_valid_records'
       AND next_action = 'continue_monitoring'
       AND last_valid_record_at IS NOT NULL
       AND decode_error_packets = 0 AND template_misses = 0
       AND queue_dropped_records = 0 AND emit_dropped_records = 0
       AND template_state <> 'missing')
      OR
      (state = 'degraded'
       AND (
         (reason IN ('waiting_for_templates', 'template_missing')
          AND next_action = 'verify_exporter_templates'
          AND emit_dropped_records = 0 AND queue_dropped_records = 0
          AND decode_error_packets = 0
          AND (
            (reason = 'waiting_for_templates'
             AND last_valid_record_at IS NULL
             AND template_state = 'learning'
             AND template_misses = 0)
            OR
            (reason = 'template_missing'
             AND (template_misses > 0 OR template_state = 'missing'))
          ))
         OR
         (reason IN ('decode_errors', 'no_valid_records')
          AND next_action = 'verify_exporter_protocol'
          AND emit_dropped_records = 0 AND queue_dropped_records = 0
          AND (
            (reason = 'decode_errors' AND decode_error_packets > 0)
            OR
            (reason = 'no_valid_records'
             AND decode_error_packets = 0
             AND template_misses = 0
             AND last_valid_record_at IS NULL
             AND template_state NOT IN ('learning', 'missing'))
          ))
         OR
         (reason = 'queue_loss'
          AND next_action = 'reduce_local_ingest_pressure'
          AND emit_dropped_records = 0 AND queue_dropped_records > 0)
         OR
         (reason = 'emit_loss'
          AND next_action = 'verify_local_bus_delivery'
          AND emit_dropped_records > 0)
       ))
      OR
      (state = 'stale'
       AND reason = 'no_recent_packets'
       AND next_action = 'verify_exporter_delivery')
      OR
      (state = 'refused'
       AND reason = 'sender_not_allowed'
       AND next_action = 'add_sender_to_allowed_sources'
       AND packets_received > 0 AND records_decoded = 0
       AND decode_error_packets = 0 AND template_misses = 0
       AND queue_dropped_records = 0 AND emit_dropped_records = 0)
            ) NOT VALID;
    END IF;
END $refused_senders$;
