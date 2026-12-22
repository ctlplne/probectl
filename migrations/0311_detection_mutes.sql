-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- What a tenant does not want to hear about any more: one kind of detection, one
-- target, or one kind on one target. A muted detection raises no incident and is
-- not sent to the SIEM. An empty kind or target means "any", so at least one of
-- them is set.
CREATE TABLE IF NOT EXISTS detection_mutes (
    tenant_id  uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id         uuid        NOT NULL DEFAULT gen_random_uuid(),
    kind       text        NOT NULL DEFAULT '' CHECK (kind ~ '^[a-z0-9_.-]{0,80}$'),
    target     text        NOT NULL DEFAULT '' CHECK (length(target) <= 255 AND target = lower(target)),
    reason     text        NOT NULL CHECK (length(reason) BETWEEN 1 AND 300),
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, kind, target),
    CHECK (kind <> '' OR target <> '')
);

ALTER TABLE detection_mutes ENABLE ROW LEVEL SECURITY;
ALTER TABLE detection_mutes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON detection_mutes;
CREATE POLICY tenant_isolation ON detection_mutes
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON detection_mutes TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON detection_mutes;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON detection_mutes
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE detection_mutes ENABLE ALWAYS TRIGGER tenant_write_fence;
