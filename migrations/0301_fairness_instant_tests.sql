-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A tenant's own bound for on-demand test runs. The provider API accepted this
-- field and answered as if it had stored it, but there was no column for it.
-- NULL keeps inheriting the deployment default, like every other bound.
ALTER TABLE tenant_fairness
  ADD COLUMN IF NOT EXISTS instant_test_agents_per_sec double precision;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'tenant_fairness_instant_test_agents_per_sec_positive'
      AND conrelid = 'tenant_fairness'::regclass
  ) THEN
    ALTER TABLE tenant_fairness
      ADD CONSTRAINT tenant_fairness_instant_test_agents_per_sec_positive
      CHECK (instant_test_agents_per_sec IS NULL OR instant_test_agents_per_sec > 0) NOT VALID;
  END IF;
END $$;
