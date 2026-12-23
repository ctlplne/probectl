-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- What a tenant pays for a link to a transit provider, a peer or an exchange: a price for
-- each Mbps of its busy rate, a commit that is paid either way, and a fee. The link is an
-- interface of a device that probectl polls.
CREATE TABLE IF NOT EXISTS cost_links (
    tenant_id      uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id             uuid        NOT NULL DEFAULT gen_random_uuid(),
    name           text        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    device         text        NOT NULL CHECK (length(device) BETWEEN 1 AND 255),
    if_name        text        NOT NULL DEFAULT '' CHECK (length(if_name) <= 255),
    if_index       text        NOT NULL DEFAULT '' CHECK (length(if_index) <= 20),
    price_per_mbps double precision NOT NULL CHECK (price_per_mbps >= 0 AND price_per_mbps <= 1e9),
    commit_mbps    double precision NOT NULL DEFAULT 0 CHECK (commit_mbps >= 0 AND commit_mbps <= 1e9),
    monthly_fee    double precision NOT NULL DEFAULT 0 CHECK (monthly_fee >= 0 AND monthly_fee <= 1e12),
    currency       text        NOT NULL DEFAULT 'USD' CHECK (currency ~ '^[A-Z]{3}$'),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name),
    CHECK (if_name <> '' OR if_index <> '')
);

ALTER TABLE cost_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE cost_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON cost_links;
CREATE POLICY tenant_isolation ON cost_links
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON cost_links TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON cost_links;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON cost_links
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE cost_links ENABLE ALWAYS TRIGGER tenant_write_fence;
