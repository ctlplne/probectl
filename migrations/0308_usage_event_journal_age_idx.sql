-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Finds the events of one tenant that the journal may forget (0307).
-- probectl:no-tx: CREATE INDEX CONCURRENTLY is rejected inside a PostgreSQL transaction
CREATE INDEX CONCURRENTLY IF NOT EXISTS usage_event_journal_age_idx
    ON public.usage_event_journal (tenant_id, recorded_at);
