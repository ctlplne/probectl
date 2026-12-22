-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- An AI question sent with an Idempotency-Key is answered once. For a few
-- minutes its answer waits here, so that a repeat of the request after a lost
-- response returns the same answer and is counted once. The key is kept as a
-- hash together with the person who sent it, and the answer is sealed with the
-- tenant's key. A row without an answer means the question is being answered.
CREATE TABLE IF NOT EXISTS ai_answer_replays (
    tenant_id    uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_hash     bytea       NOT NULL CHECK (octet_length(key_hash) = 32),
    request_hash bytea       NOT NULL CHECK (octet_length(request_hash) = 32),
    access_hash  bytea       NOT NULL CHECK (octet_length(access_hash) = 32),
    answer_id    text        NOT NULL DEFAULT '',
    answer       text        NOT NULL DEFAULT '',
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, key_hash)
);
CREATE INDEX IF NOT EXISTS ai_answer_replays_expiry_idx ON ai_answer_replays (tenant_id, expires_at);

ALTER TABLE ai_answer_replays ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_answer_replays FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON ai_answer_replays;
CREATE POLICY tenant_isolation ON ai_answer_replays
    USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ai_answer_replays TO probectl_app;

DROP TRIGGER IF EXISTS tenant_write_fence ON ai_answer_replays;
CREATE TRIGGER tenant_write_fence
    BEFORE INSERT OR UPDATE ON ai_answer_replays
    FOR EACH ROW EXECUTE FUNCTION probectl_enforce_tenant_write_fence();
ALTER TABLE ai_answer_replays ENABLE ALWAYS TRIGGER tenant_write_fence;
