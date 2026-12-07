-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- A tenant can revoke break-glass access while its own audit stream is down.
-- The provider grant and provider receipt commit first so access is gone;
-- this marker makes the missing tenant receipt durable and retryable. The
-- grant is provider-owned operational metadata, never tenant telemetry.
ALTER TABLE public.break_glass_grants
    ADD COLUMN IF NOT EXISTS tenant_revoke_audit_pending boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS tenant_revoke_audit_attempted_at timestamptz,
    ADD COLUMN IF NOT EXISTS tenant_revoke_audit_delivered_at timestamptz;

-- lock-ok: break_glass_grants is a small provider-owned grant table, not a hot
-- telemetry table; this partial index bounds each reconciliation pass.
CREATE INDEX IF NOT EXISTS break_glass_tenant_audit_pending_idx
    ON public.break_glass_grants (tenant_revoke_audit_attempted_at, revoked_at, id)
    WHERE tenant_revoke_audit_pending;
