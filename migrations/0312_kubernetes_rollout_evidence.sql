-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- Which image an agent that runs in Kubernetes was started from, so that a
-- rollout can verify it (docs/ops/fleet-rollout.md). Two halves, both replaced
-- in place and both useless once stale:
--   what a cluster namespace runs now, as its own API server says, with the
--   public keys that check its Pods' tokens;
CREATE TABLE IF NOT EXISTS kubernetes_rollout_reports (
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    binding_id  uuid        NOT NULL,
    namespace   text        NOT NULL,
    issuer      text        NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
    jwks        bytea       NOT NULL CHECK (octet_length(jwks) <= 65536),
    pods        jsonb       NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, binding_id),
    FOREIGN KEY (tenant_id, binding_id) REFERENCES kubernetes_inventory_sources (tenant_id, id) ON DELETE CASCADE
);
--   and which of those Pods an agent has proved to be its own. The token that
--   proved it is not kept.
CREATE TABLE IF NOT EXISTS kubernetes_pod_proofs (
    tenant_id  uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_id   uuid        NOT NULL,
    pod_uid    text        NOT NULL CHECK (length(pod_uid) BETWEEN 1 AND 128),
    binding_id uuid        NOT NULL,
    proved_at  timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, pod_uid),
    FOREIGN KEY (tenant_id, binding_id) REFERENCES kubernetes_inventory_sources (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS kubernetes_pod_proofs_age_idx ON kubernetes_pod_proofs (tenant_id, proved_at);

DO $kubernetes_rollout$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['kubernetes_rollout_reports', 'kubernetes_pod_proofs'] LOOP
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
$kubernetes_rollout$;
