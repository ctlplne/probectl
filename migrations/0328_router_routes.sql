-- SPDX-License-Identifier: BUSL-1.1
--
-- Use of this source code is governed by the Business Source License 1.1
-- in the LICENSE file at the root of this repository; on its Change Date
-- each version converts to the Mozilla Public License 2.0.

-- What a tenant's own routers say about their routes, as an agent beside them passes it
-- on (BMP, RFC 7854). A watched prefix is compared with it the moment it arrives. Until
-- now a hijack that the own router saw raised nothing, because a watch read the public
-- route tables only.
CREATE TABLE IF NOT EXISTS bgp_routers (
    tenant_id    uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id           uuid        NOT NULL DEFAULT gen_random_uuid(),
    agent_id     uuid        NOT NULL,
    -- what the router calls itself; without a name, the address that it speaks from
    name         text        NOT NULL CHECK (length(name) BETWEEN 1 AND 255),
    address      text        NOT NULL DEFAULT '' CHECK (length(address) <= 64), -- as the agent sees it
    description  text        NOT NULL DEFAULT '' CHECK (length(description) <= 255),
    -- counts its connections. A route of an earlier one is not confirmed until the router repeats it.
    feed         bigint      NOT NULL DEFAULT 0,
    connected_at timestamptz,          -- null while it is not connected
    lost_at      timestamptz,
    heard_at     timestamptz NOT NULL,
    unreadable   bigint      NOT NULL DEFAULT 0, -- messages about routes that nobody could read
    left_out     bigint      NOT NULL DEFAULT 0, -- routes beyond the number that is kept
    loss_told    boolean     NOT NULL DEFAULT false, -- somebody was told that it is gone
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, agent_id, name, address)
);

-- The router itself is one of them, as the source of the routes that it chose. It has no address.
CREATE TABLE IF NOT EXISTS bgp_router_neighbors (
    tenant_id     uuid        NOT NULL,
    router_id     uuid        NOT NULL,
    id            integer     NOT NULL,
    address       text        NOT NULL DEFAULT '',
    asn           bigint      NOT NULL CHECK (asn BETWEEN 0 AND 4294967295),
    routing_table text        NOT NULL DEFAULT '', -- by its route distinguisher; empty for the global one
    feed          bigint      NOT NULL,
    up_since      timestamptz,                     -- null while the session is down
    down_since    timestamptz,
    down_reason   text        NOT NULL DEFAULT '',
    down_told     boolean     NOT NULL DEFAULT false, -- somebody was told that it is down
    PRIMARY KEY (tenant_id, router_id, id),
    UNIQUE (tenant_id, router_id, address, routing_table),
    FOREIGN KEY (tenant_id, router_id) REFERENCES bgp_routers (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS bgp_router_routes (
    tenant_id   uuid        NOT NULL,
    router_id   uuid        NOT NULL,
    neighbor_id integer     NOT NULL,
    -- heard: as the neighbor announced it. accepted: after the router's rules. chosen: what the router uses.
    view        text        NOT NULL CHECK (view IN ('heard', 'accepted', 'chosen')),
    prefix      cidr        NOT NULL,
    path_id     bigint      NOT NULL DEFAULT 0,
    origin      bigint      NOT NULL, -- the network that announces it; 0 if the path does not say
    as_path     bigint[]    NOT NULL,
    next_hop    text        NOT NULL DEFAULT '',
    since       timestamptz NOT NULL, -- of this path
    feed        bigint      NOT NULL,
    PRIMARY KEY (tenant_id, router_id, neighbor_id, view, prefix, path_id),
    FOREIGN KEY (tenant_id, router_id) REFERENCES bgp_routers (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS bgp_router_routes_prefix_idx ON bgp_router_routes (tenant_id, prefix);

DO $router_routes$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['bgp_routers', 'bgp_router_neighbors', 'bgp_router_routes'] LOOP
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
$router_routes$;

-- A watch can also tell when the way to a network changes.
ALTER TABLE bgp_visibility_monitors ADD COLUMN IF NOT EXISTS alert_on_path boolean NOT NULL DEFAULT false;

-- What the own routers said goes into the history of a watched prefix, beside the public tables.
ALTER TABLE bgp_as_path_history DROP CONSTRAINT IF EXISTS bgp_as_path_history_source_kind_check;
ALTER TABLE bgp_as_path_history ADD CONSTRAINT bgp_as_path_history_source_kind_check
    CHECK (source_kind IN ('router_bmp','public_mrt','router')) NOT VALID;
ALTER TABLE bgp_as_path_history VALIDATE CONSTRAINT bgp_as_path_history_source_kind_check;
-- The check beside it lists what goes with each source, and has the name that Postgres gave it.
DO $history$
DECLARE c text;
BEGIN
    FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'bgp_as_path_history'::regclass AND contype = 'c'
        AND pg_get_constraintdef(oid) LIKE '%context_id IS NOT NULL%' AND conname <> 'bgp_as_path_history_origin_check' LOOP
        EXECUTE format('ALTER TABLE bgp_as_path_history DROP CONSTRAINT %I', c);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'bgp_as_path_history'::regclass AND conname = 'bgp_as_path_history_origin_check') THEN
        ALTER TABLE bgp_as_path_history ADD CONSTRAINT bgp_as_path_history_origin_check CHECK (
            (source_kind='router_bmp' AND context_id IS NOT NULL AND router_id IS NOT NULL AND collector_agent_id IS NOT NULL AND source_ref IS NOT NULL)
            OR (source_kind='router' AND context_id IS NULL AND router_id IS NULL AND collector_agent_id IS NOT NULL AND source_ref IS NOT NULL AND change_event_id IS NULL)
            OR (source_kind='public_mrt' AND context_id IS NULL AND router_id IS NULL AND collector_agent_id IS NULL AND source_ref IS NULL AND change_event_id IS NULL)) NOT VALID;
        ALTER TABLE bgp_as_path_history VALIDATE CONSTRAINT bgp_as_path_history_origin_check;
    END IF;
END
$history$;
