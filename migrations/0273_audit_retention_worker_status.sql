-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

CREATE TABLE IF NOT EXISTS public.audit_retention_worker_status (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    last_success_at timestamptz NOT NULL,
    window_seconds bigint NOT NULL,
    floor_seconds bigint NOT NULL,
    siem_identity text NOT NULL,
    prune_masked boolean NOT NULL
);
-- Older migrations set table default privileges for probectl_app. Strip those
-- inherited grants before adding the read-only health view explicitly.
REVOKE ALL ON public.audit_retention_worker_status FROM PUBLIC, probectl_app, probectl_provider;
GRANT SELECT ON public.audit_retention_worker_status TO probectl_app, probectl_provider;
GRANT SELECT, INSERT, UPDATE ON public.audit_retention_worker_status TO probectl_audit_pruner;
