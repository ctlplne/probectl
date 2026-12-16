-- SPDX-License-Identifier: BUSL-1.1
--
-- An agent reports which central tests it refused when it applied a test set,
-- and why (private_target, type_not_allowed, ...), so the console can show a
-- test that will never run instead of a green "enabled". The report replaces
-- the previous one for the agent; the epoch names the test set it describes.
-- The agents row is already tenant-scoped (RLS on tenant_id), so the report
-- inherits that boundary. Additive and idempotent.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS test_refusals jsonb NOT NULL DEFAULT '[]';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS test_refusals_epoch bigint NOT NULL DEFAULT 0;
