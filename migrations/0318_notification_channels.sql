-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Where a tenant wants to hear from probectl: a Slack channel, a mailbox, a pager.
-- Named once, then chosen by name in rules, and told about incidents if the tenant
-- wants that. The secret inside spec is sealed with the tenant's key.
CREATE TABLE IF NOT EXISTS notification_channels (
    tenant_id    uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    name         text        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    spec         jsonb       NOT NULL,
    -- the least severe incident it is told about
    incidents    text        NOT NULL DEFAULT 'none' CHECK (incidents IN ('none', 'critical', 'warning', 'info')),
    last_sent_at timestamptz,
    failed_at    timestamptz,
    problem      text        NOT NULL DEFAULT '' CHECK (length(problem) <= 300),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- Which incident each channel was told about, so that every one is told once and its end
-- goes to those who heard of its beginning. 'known' was open before the channel asked.
CREATE TABLE IF NOT EXISTS incident_messages (
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    channel_id  uuid        NOT NULL,
    incident_id uuid        NOT NULL,
    state       text        NOT NULL CHECK (state IN ('known', 'opening', 'opened', 'closed', 'failed')),
    attempts    integer     NOT NULL DEFAULT 0,
    next_at     timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, channel_id, incident_id),
    FOREIGN KEY (tenant_id, channel_id) REFERENCES notification_channels (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS incident_messages_incident_idx ON incident_messages (tenant_id, incident_id);

DO $notification_channels$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['notification_channels', 'incident_messages'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON %I
            USING (tenant_id = NULLIF(current_setting(''probectl.tenant_id'', true), '''')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting(''probectl.tenant_id'', true), '''')::uuid)', t);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO probectl_app', t);
        EXECUTE format('DROP TRIGGER IF EXISTS tenant_write_fence ON %I', t);
        EXECUTE format('CREATE TRIGGER tenant_write_fence BEFORE INSERT OR UPDATE ON %I
            FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence()', t);
        EXECUTE format('ALTER TABLE %I ENABLE ALWAYS TRIGGER tenant_write_fence', t);
    END LOOP;
END
$notification_channels$;
