-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Deleting a report schedule keeps the reports it made, so the app must be able
-- to clear their reference to it. It still cannot change what a report says: the
-- column grants, FORCE RLS and the write fence stay as they are.
DO $report_schedule_delete$
DECLARE target record;
BEGIN
    FOR target IN
        SELECT n.nspname FROM pg_namespace n JOIN pg_class c ON c.relnamespace = n.oid
         WHERE c.relname = 'dashboard_report_artifacts' AND c.relkind IN ('r', 'p')
           AND (n.nspname = 'public' OR n.nspname ~ '^t_[0-9a-f]{32}$')
    LOOP
        EXECUTE format('GRANT UPDATE (schedule_id) ON %I.dashboard_report_artifacts TO probectl_app', target.nspname);
    END LOOP;
END
$report_schedule_delete$;
