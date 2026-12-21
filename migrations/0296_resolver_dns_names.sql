-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- The registered domains a tenant's bound resolvers answered, counted per UTC
-- day, so test discovery can propose a DNS test for a busy name nobody tests
-- (FX-48, F45). The names arrive already reduced on the resolver host to the
-- registered domain (D-65); no client address, query type or answer is kept.
-- Each row carries its own expiry, set from PROBECTL_DNSTAP_NAME_DAYS when it
-- was written; a write prunes the tenant's expired rows and the daily tenant
-- retention sweep removes the rest.

CREATE TABLE IF NOT EXISTS resolver_dns_names (
    tenant_id  uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    day        date        NOT NULL,
    domain     text        NOT NULL CHECK (length(domain) BETWEEN 3 AND 253
                                           AND domain = lower(domain)
                                           AND position('{' in domain) = 0),
    lookups    bigint      NOT NULL CHECK (lookups > 0),
    last_seen  timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, day, domain)
);

CREATE INDEX IF NOT EXISTS resolver_dns_names_expiry_idx
    ON resolver_dns_names (tenant_id, expires_at);

-- The resolver minutes already counted, so a minute the listener sends again
-- (a retry that reaches another control-plane replica, or arrives after a
-- restart) is not counted twice. The resolver is named by a digest of its
-- source reference. A listener sends a minute for at most three hours, so a
-- row expires four hours after its minute.
CREATE TABLE IF NOT EXISTS resolver_dns_name_minutes (
    tenant_id     uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_digest bytea       NOT NULL CHECK (length(source_digest) = 32),
    minute_start  timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, source_digest, minute_start)
);

CREATE INDEX IF NOT EXISTS resolver_dns_name_minutes_expiry_idx
    ON resolver_dns_name_minutes (tenant_id, expires_at);

ALTER TABLE resolver_dns_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE resolver_dns_names FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON resolver_dns_names;
CREATE POLICY tenant_isolation ON resolver_dns_names
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON resolver_dns_names TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON resolver_dns_names;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON resolver_dns_names
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE resolver_dns_names ENABLE ALWAYS TRIGGER tenant_write_fence;

ALTER TABLE resolver_dns_name_minutes ENABLE ROW LEVEL SECURITY;
ALTER TABLE resolver_dns_name_minutes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON resolver_dns_name_minutes;
CREATE POLICY tenant_isolation ON resolver_dns_name_minutes
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON resolver_dns_name_minutes TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON resolver_dns_name_minutes;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON resolver_dns_name_minutes
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE resolver_dns_name_minutes ENABLE ALWAYS TRIGGER tenant_write_fence;
