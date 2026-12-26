// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// BGPRouters keeps what the tenant's own routers say about their routes, as an agent beside them
// passes it on: who the neighbors are, and which routes each of them gives the router right now.
type BGPRouters struct{}

// BGPRouter is a router that speaks, or spoke, to an agent.
type BGPRouter struct {
	ID          string `json:"id"`
	AgentID     string `json:"agent_id"`
	Name        string `json:"name"`
	Address     string `json:"address,omitempty"` // as the agent sees it
	Description string `json:"description,omitempty"`
	// ConnectedAt is since when it is connected. It is absent while the router is not.
	ConnectedAt *time.Time          `json:"connected_at,omitempty"`
	LostAt      *time.Time          `json:"lost_at,omitempty"`
	HeardAt     time.Time           `json:"heard_at"`
	Unreadable  int64               `json:"unreadable,omitempty"` // messages about routes that nobody could read
	LeftOut     int64               `json:"left_out,omitempty"`   // routes beyond the number that is kept
	Neighbors   []BGPRouterNeighbor `json:"neighbors"`
	Agent       string              `json:"agent,omitempty"` // the name of the agent beside it
	AgentOnline *bool               `json:"agent_online,omitempty"`
	feed        int64
}

// BGPRouterNeighbor is a neighbor of a router. The router itself, as the source of the routes that
// it chose, has no address.
type BGPRouterNeighbor struct {
	ID         int32      `json:"id"`
	Address    string     `json:"address,omitempty"`
	ASN        uint32     `json:"asn"`
	Table      string     `json:"table,omitempty"`
	UpSince    *time.Time `json:"up_since,omitempty"`
	DownSince  *time.Time `json:"down_since,omitempty"`
	DownReason string     `json:"down_reason,omitempty"`
	Prefixes   int64      `json:"prefixes"`
}

// Limits of what is kept for one agent, whatever the routers beside it say. A router is known by its name, and one in a
// container has another name each time that it is made anew. Its routes are counted by weight: one for each route, and
// one more for each 16 networks on its way, because the way is kept with every route.
const (
	bgpRoutersOfAgent    = 8
	bgpNeighborsOfRouter = 4096
)

// The views of a route, by how far it got into the router.
const (
	RouteHeard    = "heard"    // as the neighbor announced it
	RouteAccepted = "accepted" // after the router's rules
	RouteChosen   = "chosen"   // what the router uses
)

// BGPRouterRoute is one route that a router has now, or had when it was heard last.
type BGPRouterRoute struct {
	RouterID        string       `json:"router_id"`
	Router          string       `json:"router"`
	NeighborID      int32        `json:"-"`
	Neighbor        string       `json:"neighbor,omitempty"`
	NeighborASN     uint32       `json:"neighbor_asn"`
	Table           string       `json:"table,omitempty"`
	View            string       `json:"view"`
	Prefix          netip.Prefix `json:"prefix"`
	PathID          uint32       `json:"path_id,omitempty"`
	Origin          uint32       `json:"origin"`
	Path            []uint32     `json:"path"`
	NextHop         string       `json:"next_hop,omitempty"`
	Since           time.Time    `json:"since"`
	RouterConnected bool         `json:"router_connected"`
	RouterHeardAt   time.Time    `json:"router_heard_at"`
}

// BGPRouteChange is a route that a router announced or took back, in the order of its feed.
type BGPRouteChange struct {
	NeighborID int32
	View       string
	Prefix     netip.Prefix
	PathID     uint32
	Gone       bool
	Origin     uint32
	Path       []uint32
	NextHop    string
	Since      time.Time
}

// Connect notes that a router began to speak, and returns it with the number of this connection.
// What it said earlier stays until it repeats or takes back each route.
func (BGPRouters) Connect(ctx context.Context, s tenancy.Scope, agentID, name, address, description string, now time.Time) (BGPRouter, int64, error) {
	r := BGPRouter{AgentID: agentID, Name: name, Address: address, Description: description, ConnectedAt: &now, HeardAt: now}
	err := s.Q.QueryRow(ctx, `INSERT INTO bgp_routers (tenant_id, agent_id, name, address, description, feed, connected_at, heard_at)
		VALUES ($1, $2, $3, $4, $5, 1, $6, $6)
		ON CONFLICT (tenant_id, agent_id, name, address) DO UPDATE SET description = EXCLUDED.description, feed = bgp_routers.feed + 1,
		  connected_at = EXCLUDED.connected_at, heard_at = EXCLUDED.heard_at, unreadable = 0, left_out = 0
		RETURNING id::text, feed`, s.Tenant.String(), agentID, name, address, description, now).Scan(&r.ID, &r.feed)
	if err != nil {
		return r, 0, err
	}
	// The routers of this agent that were gone the longest are forgotten, with their routes.
	_, err = s.Q.Exec(ctx, `DELETE FROM bgp_routers WHERE tenant_id = $1 AND agent_id = $2 AND connected_at IS NULL AND id NOT IN (
		SELECT id FROM bgp_routers WHERE tenant_id = $1 AND agent_id = $2 ORDER BY connected_at IS NOT NULL DESC, heard_at DESC LIMIT $3)`,
		s.Tenant.String(), agentID, bgpRoutersOfAgent)
	return r, r.feed, err
}

// ErrBGPRouterMovedOn means that a feed cannot go on: the router has begun a new one, or is not known.
var ErrBGPRouterMovedOn = errors.New("bgp router: its feed cannot be resumed")

// Resume goes on with a feed that ended in order. The router noticed nothing of it, and what it said holds.
func (b BGPRouters) Resume(ctx context.Context, s tenancy.Scope, routerID, agentID string, feed int64, now time.Time) (BGPRouter, error) {
	if !bgpVisibilityID(routerID) {
		return BGPRouter{}, ErrBGPRouterMovedOn
	}
	tag, err := s.Q.Exec(ctx, `UPDATE bgp_routers SET heard_at = $5 WHERE tenant_id = $1 AND id = $2 AND agent_id = $3 AND feed = $4 AND connected_at IS NOT NULL`,
		s.Tenant.String(), routerID, agentID, feed, now)
	if err != nil {
		return BGPRouter{}, err
	}
	routers, err := b.List(ctx, s)
	at := slices.IndexFunc(routers, func(r BGPRouter) bool { return r.ID == routerID })
	if err != nil || at < 0 || tag.RowsAffected() == 0 {
		return BGPRouter{}, cmp.Or(err, ErrBGPRouterMovedOn)
	}
	return routers[at], nil
}

// Heard notes that a router still speaks, and what of it could not be read or kept. It reports false when the router
// has connected anew since: the feed that asks is an old one, and must not write any more.
func (BGPRouters) Heard(ctx context.Context, s tenancy.Scope, routerID string, feed, unreadable, leftOut int64, now time.Time) (bool, error) {
	tag, err := s.Q.Exec(ctx, `UPDATE bgp_routers SET heard_at = $4, unreadable = unreadable + $5, left_out = left_out + $6
		WHERE tenant_id = $1 AND id = $2 AND feed = $3`, s.Tenant.String(), routerID, feed, now, unreadable, leftOut)
	return tag.RowsAffected() == 1, err
}

// Disconnect notes that a feed ended. Nobody knows from then on what the router has.
func (BGPRouters) Disconnect(ctx context.Context, s tenancy.Scope, routerID string, feed int64, now time.Time) error {
	_, err := s.Q.Exec(ctx, `UPDATE bgp_routers SET connected_at = NULL, lost_at = $4 WHERE tenant_id = $1 AND id = $2 AND feed = $3 AND connected_at IS NOT NULL`,
		s.Tenant.String(), routerID, feed, now)
	return err
}

// NeighborUp notes that the session with a neighbor is up, and returns the neighbor's number.
func (BGPRouters) NeighborUp(ctx context.Context, s tenancy.Scope, routerID string, feed int64, n bgp.RouterNeighbor, at time.Time) (int32, error) {
	var id int32
	err := s.Q.QueryRow(ctx, `INSERT INTO bgp_router_neighbors AS n (tenant_id, router_id, id, address, asn, routing_table, feed, up_since)
		SELECT $1, $2, COALESCE(max(id), 0) + 1, $3, $4, $5, $6, $7 FROM bgp_router_neighbors WHERE tenant_id = $1 AND router_id = $2
		ON CONFLICT (tenant_id, router_id, address, routing_table) DO UPDATE SET asn = EXCLUDED.asn, feed = EXCLUDED.feed,
		  up_since = CASE WHEN n.up_since IS NOT NULL AND n.asn = EXCLUDED.asn THEN LEAST(n.up_since, EXCLUDED.up_since) ELSE EXCLUDED.up_since END,
		  down_since = NULL, down_reason = ''
		RETURNING id`, s.Tenant.String(), routerID, neighborAddress(n), int64(n.ASN), n.Table, feed, at).Scan(&id)
	if err != nil || id <= bgpNeighborsOfRouter {
		return id, err
	}
	// Those that are down the longest are forgotten. They have no routes any more.
	_, err = s.Q.Exec(ctx, `DELETE FROM bgp_router_neighbors WHERE tenant_id = $1 AND router_id = $2 AND up_since IS NULL AND id NOT IN (
		SELECT id FROM bgp_router_neighbors WHERE tenant_id = $1 AND router_id = $2 ORDER BY up_since IS NOT NULL DESC, down_since DESC NULLS LAST, id DESC LIMIT $3)`,
		s.Tenant.String(), routerID, bgpNeighborsOfRouter)
	return id, err
}

func neighborAddress(n bgp.RouterNeighbor) string {
	if n.Itself() {
		return ""
	}
	return n.Address.Unmap().String()
}

// NeighborDown notes that the session with a neighbor ended. The router drops what the neighbor announced. A router
// does not always say that it also dropped its own choice of such a route, so what leads to the neighbor goes, too. It
// returns what went, by weight.
func (BGPRouters) NeighborDown(ctx context.Context, s tenancy.Scope, routerID string, neighborID int32, reason string, at time.Time) (int64, error) {
	if _, err := s.Q.Exec(ctx, `UPDATE bgp_router_neighbors SET up_since = NULL, down_since = $4, down_reason = $5
		WHERE tenant_id = $1 AND router_id = $2 AND id = $3`, s.Tenant.String(), routerID, neighborID, at, reason); err != nil {
		return 0, err
	}
	return dropped(ctx, s, `DELETE FROM bgp_router_routes r USING bgp_router_neighbors n
		WHERE n.tenant_id = $1 AND n.router_id = $2 AND n.id = $3 AND r.tenant_id = $1 AND r.router_id = $2
		  AND (r.neighbor_id = n.id OR r.view = 'chosen' AND n.address <> '' AND r.next_hop = n.address) RETURNING r.as_path`, s.Tenant.String(), routerID, neighborID)
}

// dropped runs a statement that returns the paths of the routes it deletes, and says what they weighed.
func dropped(ctx context.Context, s tenancy.Scope, statement string, args ...any) (weight int64, err error) {
	err = s.Q.QueryRow(ctx, `WITH gone AS (`+statement+`) SELECT COALESCE(sum(1 + cardinality(as_path) / 16), 0) FROM gone`, args...).Scan(&weight)
	return weight, err
}

// Apply writes what changed. A route that is there with the same path is only confirmed. It returns how much more or less
// the routes weigh.
func (BGPRouters) Apply(ctx context.Context, s tenancy.Scope, routerID string, feed int64, changes []BGPRouteChange) (more int64, err error) {
	// Of several changes of one route the last one counts, and one statement must not touch a row twice.
	last := make(map[bgpRouteKey]int, len(changes))
	for i, c := range changes {
		last[c.key()] = i
	}
	var gone, there routeColumns
	for i, c := range changes {
		switch {
		case last[c.key()] != i:
		case c.Gone:
			gone.add(c)
		default:
			there.add(c)
		}
	}
	if len(gone.views) > 0 {
		less, err := dropped(ctx, s, `DELETE FROM bgp_router_routes r USING unnest($3::integer[], $4::text[], $5::cidr[], $6::bigint[]) AS g(neighbor, view, prefix, path_id)
			WHERE r.tenant_id = $1 AND r.router_id = $2 AND r.neighbor_id = g.neighbor AND r.view = g.view AND r.prefix = g.prefix AND r.path_id = g.path_id RETURNING r.as_path`,
			s.Tenant.String(), routerID, gone.neighbors, gone.views, gone.prefixes, gone.pathIDs)
		if err != nil {
			return 0, err
		}
		more -= less
	}
	if len(there.views) == 0 {
		return more, nil
	}
	var added int64
	err = s.Q.QueryRow(ctx, `WITH said AS (
		  SELECT * FROM unnest($3::integer[], $4::text[], $5::cidr[], $6::bigint[], $7::bigint[], $8::text[], $9::text[], $10::timestamptz[])
		    AS said(neighbor, view, prefix, path_id, origin, as_path, next_hop, since)),
		written AS (
		  INSERT INTO bgp_router_routes AS r (tenant_id, router_id, neighbor_id, view, prefix, path_id, origin, as_path, next_hop, since, feed)
		  SELECT $1, $2, neighbor, view, prefix, path_id, origin, as_path::bigint[], next_hop, since, $11 FROM said
		  ON CONFLICT (tenant_id, router_id, neighbor_id, view, prefix, path_id) DO UPDATE SET origin = EXCLUDED.origin,
		    since = CASE WHEN r.as_path = EXCLUDED.as_path AND r.next_hop = EXCLUDED.next_hop THEN LEAST(r.since, EXCLUDED.since) ELSE EXCLUDED.since END,
		    as_path = EXCLUDED.as_path, next_hop = EXCLUDED.next_hop, feed = EXCLUDED.feed)
		SELECT COALESCE(sum(1 + cardinality(said.as_path::bigint[]) / 16 - COALESCE(1 + cardinality(r.as_path) / 16, 0)), 0) FROM said LEFT JOIN bgp_router_routes r ON r.tenant_id = $1
		  AND r.router_id = $2 AND r.neighbor_id = said.neighbor AND r.view = said.view AND r.prefix = said.prefix AND r.path_id = said.path_id`,
		s.Tenant.String(), routerID, there.neighbors, there.views, there.prefixes, there.pathIDs, there.origins, there.paths, there.nextHops, there.sinces, feed).Scan(&added)
	return more + added, err
}

type bgpRouteKey struct {
	neighbor int32
	view     string
	prefix   netip.Prefix
	pathID   uint32
}

func (c BGPRouteChange) key() bgpRouteKey {
	return bgpRouteKey{c.NeighborID, c.View, c.Prefix, c.PathID}
}

type routeColumns struct {
	neighbors []int32
	views     []string
	prefixes  []string
	pathIDs   []int64
	origins   []int64
	paths     []string
	nextHops  []string
	sinces    []time.Time
}

func (c *routeColumns) add(r BGPRouteChange) {
	c.neighbors, c.views = append(c.neighbors, r.NeighborID), append(c.views, r.View)
	c.prefixes, c.pathIDs = append(c.prefixes, r.Prefix.String()), append(c.pathIDs, int64(r.PathID))
	c.origins, c.nextHops, c.sinces = append(c.origins, int64(r.Origin)), append(c.nextHops, r.NextHop), append(c.sinces, r.Since)
	path := make([]string, len(r.Path))
	for i, asn := range r.Path {
		path[i] = strconv.FormatUint(uint64(asn), 10)
	}
	c.paths = append(c.paths, "{"+strings.Join(path, ",")+"}")
}

// TableTold removes the routes of a neighbor's view that the router did not repeat in this feed, now that it has told
// all of them. ip is 4 or 6. It returns what went, by weight.
func (BGPRouters) TableTold(ctx context.Context, s tenancy.Scope, routerID string, neighborID int32, view string, ip int, feed int64) (int64, error) {
	return dropped(ctx, s, `DELETE FROM bgp_router_routes WHERE tenant_id = $1 AND router_id = $2 AND neighbor_id = $3 AND view = $4 AND family(prefix) = $5 AND feed < $6 RETURNING as_path`,
		s.Tenant.String(), routerID, neighborID, view, ip, feed)
}

// Settle ends what an earlier feed left behind: neighbors that did not come up again, and routes that nobody repeated.
// It is for the time when a router must have told everything.
func (BGPRouters) Settle(ctx context.Context, s tenancy.Scope, routerID string, feed int64, at time.Time) (int64, error) {
	if _, err := s.Q.Exec(ctx, `UPDATE bgp_router_neighbors SET up_since = NULL, down_since = $4, down_reason = $5
		WHERE tenant_id = $1 AND router_id = $2 AND feed < $3 AND up_since IS NOT NULL`, s.Tenant.String(), routerID, feed, at, bgp.DownNotMonitored); err != nil {
		return 0, err
	}
	return dropped(ctx, s, `DELETE FROM bgp_router_routes WHERE tenant_id = $1 AND router_id = $2 AND feed < $3 RETURNING as_path`, s.Tenant.String(), routerID, feed)
}

// List returns the tenant's routers with their neighbors, by name, without how many prefixes each neighbor gave.
func (BGPRouters) List(ctx context.Context, s tenancy.Scope) ([]BGPRouter, error) {
	rows, err := s.Q.Query(ctx, `SELECT r.id::text, r.agent_id::text, r.name, r.address, r.description, r.connected_at, r.lost_at, r.heard_at, r.unreadable, r.left_out, r.feed,
		    COALESCE(NULLIF(a.name, ''), a.hostname, ''), COALESCE(a.last_seen_at > now() - interval '5 minutes', false)
		  FROM (SELECT * FROM bgp_routers WHERE tenant_id = $1 ORDER BY connected_at IS NULL, heard_at DESC LIMIT 1024) r
		  LEFT JOIN agents a ON a.tenant_id = r.tenant_id AND a.id = r.agent_id ORDER BY r.name, r.id`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	routers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BGPRouter, error) {
		r := BGPRouter{Neighbors: []BGPRouterNeighbor{}}
		return r, row.Scan(&r.ID, &r.AgentID, &r.Name, &r.Address, &r.Description, &r.ConnectedAt, &r.LostAt, &r.HeardAt, &r.Unreadable, &r.LeftOut, &r.feed,
			&r.Agent, &r.AgentOnline)
	})
	if err != nil {
		return nil, err
	}
	at := make(map[string]int, len(routers))
	for i, r := range routers {
		at[r.ID] = i
	}
	rows, err = s.Q.Query(ctx, `SELECT n.router_id::text, n.id, n.address, n.asn, n.routing_table, n.up_since, n.down_since, n.down_reason
		  FROM bgp_router_neighbors n WHERE n.tenant_id = $1 ORDER BY n.address <> '', n.id`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	var router string
	var n BGPRouterNeighbor
	var asn int64
	_, err = pgx.ForEachRow(rows, []any{&router, &n.ID, &n.Address, &asn, &n.Table, &n.UpSince, &n.DownSince, &n.DownReason}, func() error {
		if i, ok := at[router]; ok {
			n.ASN = uint32(asn) //nolint:gosec // the table allows 0 to 4294967295
			routers[i].Neighbors = append(routers[i].Neighbors, n)
		}
		return nil
	})
	return routers, err
}

// Prefixes counts the prefixes that each neighbor gave its router, by the ID of the router and the number of the neighbor.
// It reads every route of the tenant, which takes a second for the table of the whole internet.
func (BGPRouters) Prefixes(ctx context.Context, s tenancy.Scope) (map[string]map[int32]int64, error) {
	rows, err := s.Q.Query(ctx, `SELECT router_id::text, neighbor_id, count(DISTINCT prefix) FROM bgp_router_routes WHERE tenant_id = $1 GROUP BY 1, 2`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	out := map[string]map[int32]int64{}
	var router string
	var neighbor int32
	var n int64
	_, err = pgx.ForEachRow(rows, []any{&router, &neighbor, &n}, func() error {
		if out[router] == nil {
			out[router] = map[int32]int64{}
		}
		out[router][neighbor] = n
		return nil
	})
	return out, err
}

// RemoveUnheard forgets the routers whose agent was deleted, connected or not: its feed ends with it. It returns which.
func (BGPRouters) RemoveUnheard(ctx context.Context, s tenancy.Scope) ([]string, error) {
	rows, err := s.Q.Query(ctx, `DELETE FROM bgp_routers r WHERE r.tenant_id = $1
		AND NOT EXISTS (SELECT FROM agents a WHERE a.tenant_id = r.tenant_id AND a.id = r.agent_id) RETURNING r.id::text`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ErrBGPRouterConnected means that a router cannot be forgotten: it would be back at its next word.
var ErrBGPRouterConnected = errors.New("bgp router: it is connected")

// Remove forgets a router that is not connected, with everything that it told.
func (BGPRouters) Remove(ctx context.Context, s tenancy.Scope, id string) error {
	if !bgpVisibilityID(id) {
		return notFound("router", pgx.ErrNoRows)
	}
	var connected bool
	if err := s.Q.QueryRow(ctx, `SELECT connected_at IS NOT NULL FROM bgp_routers WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, s.Tenant.String(), id).Scan(&connected); err != nil {
		return notFound("router", err)
	}
	if connected {
		return ErrBGPRouterConnected
	}
	_, err := s.Q.Exec(ctx, `DELETE FROM bgp_routers WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), id)
	return err
}

const bgpRouterRouteColumns = `r.router_id::text, t.name, r.neighbor_id, n.address, n.asn, n.routing_table, r.view, r.prefix::text, r.path_id, r.origin, r.as_path, r.next_hop, r.since,
	t.connected_at IS NOT NULL, t.heard_at`

const bgpRouterRouteJoin = ` JOIN bgp_routers t ON t.tenant_id = r.tenant_id AND t.id = r.router_id
	JOIN bgp_router_neighbors n ON n.tenant_id = r.tenant_id AND n.router_id = r.router_id AND n.id = r.neighbor_id `

func scanBGPRouterRoutes(rows pgx.Rows, err error) ([]BGPRouterRoute, error) {
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (BGPRouterRoute, error) {
		var r BGPRouterRoute
		var prefix string
		var asn, pathID, origin int64
		var path []int64
		if err := row.Scan(&r.RouterID, &r.Router, &r.NeighborID, &r.Neighbor, &asn, &r.Table, &r.View, &prefix, &pathID, &origin, &path, &r.NextHop, &r.Since,
			&r.RouterConnected, &r.RouterHeardAt); err != nil {
			return r, err
		}
		r.NeighborASN, r.PathID, r.Origin = uint32(asn), uint32(pathID), uint32(origin) //nolint:gosec // they went in as uint32
		r.Path = make([]uint32, len(path))
		for i, asn := range path {
			r.Path[i] = uint32(asn) //nolint:gosec // it went in as uint32
		}
		parsed, err := netip.ParsePrefix(prefix)
		r.Prefix = parsed
		return r, err
	})
}

// Around returns the routes for some prefixes and for parts of them, at most limit, the largest first. With a router ID
// it asks that router alone.
func (BGPRouters) Around(ctx context.Context, s tenancy.Scope, routerID string, prefixes []netip.Prefix, limit int) ([]BGPRouterRoute, error) {
	text := make([]string, len(prefixes))
	for i, p := range prefixes {
		text[i] = p.String()
	}
	return scanBGPRouterRoutes(s.Q.Query(ctx, `SELECT `+bgpRouterRouteColumns+` FROM (
		  SELECT DISTINCT r.* FROM unnest($2::cidr[]) AS asked(prefix)
		    JOIN bgp_router_routes r ON r.tenant_id = $1 AND r.prefix <<= asked.prefix AND ($3 = '' OR r.router_id = NULLIF($3, '')::uuid)) r`+
		bgpRouterRouteJoin+`ORDER BY masklen(r.prefix), r.prefix, t.name, n.id, r.view, r.path_id LIMIT $4`, s.Tenant.String(), text, routerID, limit))
}

// Covering returns the routes for the smallest network around a prefix or an address, itself included.
func (BGPRouters) Covering(ctx context.Context, s tenancy.Scope, prefix netip.Prefix) ([]BGPRouterRoute, error) {
	around := make([]string, 0, prefix.Bits()+1)
	for bits := prefix.Bits(); bits >= 0; bits-- {
		around = append(around, netip.PrefixFrom(prefix.Addr(), bits).Masked().String())
	}
	return scanBGPRouterRoutes(s.Q.Query(ctx, `SELECT `+bgpRouterRouteColumns+` FROM bgp_router_routes r`+bgpRouterRouteJoin+`
		WHERE r.tenant_id = $1 AND r.prefix = (SELECT prefix FROM bgp_router_routes WHERE tenant_id = $1 AND prefix = ANY($2::cidr[]) ORDER BY masklen(prefix) DESC LIMIT 1)
		ORDER BY t.name, n.id, r.view, r.path_id`, s.Tenant.String(), around))
}

// Exactly returns the routes for some prefixes, and not for parts of them, at most limit.
func (BGPRouters) Exactly(ctx context.Context, s tenancy.Scope, prefixes []netip.Prefix, limit int) ([]BGPRouterRoute, error) {
	text := make([]string, len(prefixes))
	for i, p := range prefixes {
		text[i] = p.String()
	}
	return scanBGPRouterRoutes(s.Q.Query(ctx, `SELECT `+bgpRouterRouteColumns+` FROM bgp_router_routes r`+bgpRouterRouteJoin+`
		WHERE r.tenant_id = $1 AND r.prefix = ANY($2::cidr[]) ORDER BY r.prefix, t.name, n.id, r.view, r.path_id LIMIT $3`, s.Tenant.String(), text, limit))
}

// BGPOriginated is a network and who announces it.
type BGPOriginated struct {
	Prefix netip.Prefix
	Origin uint32
}

// Origins calls take with every network that the routers know, and the network that announces it. It is for the
// comparison of all of them with the signed route origins.
func (BGPRouters) Origins(ctx context.Context, s tenancy.Scope, take func(BGPOriginated) error) error {
	rows, err := s.Q.Query(ctx, `SELECT DISTINCT prefix::text, origin FROM bgp_router_routes WHERE tenant_id = $1 AND origin <> 0`, s.Tenant.String())
	if err != nil {
		return err
	}
	var prefix string
	var origin int64
	_, err = pgx.ForEachRow(rows, []any{&prefix, &origin}, func() error {
		parsed, err := netip.ParsePrefix(prefix)
		if err != nil {
			return err
		}
		return take(BGPOriginated{parsed, uint32(origin)}) //nolint:gosec // it went in as uint32
	})
	return err
}

// OnMap returns the networks that the routers know, and who announces them, for a map that shows at most limit. If there
// are more, it returns the watched networks with their parts.
func (BGPRouters) OnMap(ctx context.Context, s tenancy.Scope, limit int) ([]BGPOriginated, error) {
	// A router tells one network once for each neighbor and view. Whoever has more rows than that has more networks.
	rows, err := s.Q.Query(ctx, `WITH known AS MATERIALIZED (SELECT prefix, origin FROM bgp_router_routes WHERE tenant_id = $1 AND origin <> 0 LIMIT $2 * 10 + 1),
		  few AS (SELECT count(*) <= $2 * 10 AND count(DISTINCT (prefix, origin)) <= $2 AS yes FROM known)
		SELECT prefix::text, origin FROM (
		  SELECT prefix, origin FROM known WHERE (SELECT yes FROM few)
		  UNION
		  SELECT r.prefix, r.origin FROM bgp_visibility_monitors m JOIN bgp_router_routes r ON r.tenant_id = m.tenant_id AND r.prefix <<= m.prefix
		   WHERE NOT (SELECT yes FROM few) AND m.tenant_id = $1 AND r.origin <> 0) shown
		ORDER BY masklen(prefix), prefix, origin LIMIT $2`, s.Tenant.String(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (BGPOriginated, error) {
		var prefix string
		var origin int64
		if err := row.Scan(&prefix, &origin); err != nil {
			return BGPOriginated{}, err
		}
		parsed, err := netip.ParsePrefix(prefix)
		return BGPOriginated{parsed, uint32(origin)}, err //nolint:gosec // it went in as uint32
	})
}

// Weight is what the routes that are kept of a router weigh.
func (BGPRouters) Weight(ctx context.Context, s tenancy.Scope, routerID string) (n int64, err error) {
	err = s.Q.QueryRow(ctx, `SELECT COALESCE(sum(1 + cardinality(as_path) / 16), 0) FROM bgp_router_routes WHERE tenant_id = $1 AND router_id = $2`, s.Tenant.String(), routerID).Scan(&n)
	return n, err
}

// BGPWatchedRouter is a router with what somebody has been told about its silence.
type BGPWatchedRouter struct {
	ID, Name            string
	ConnectedAt, LostAt *time.Time
	LossTold            bool
	Agent               string // the name of the agent beside it
	AgentOnline         bool
	Neighbors           []BGPWatchedNeighbor
}

// BGPWatchedNeighbor is a neighbor with the same.
type BGPWatchedNeighbor struct {
	ID                 int32
	Address            string
	ASN                uint32
	UpSince, DownSince *time.Time
	DownReason         string
	DownTold           bool
}

// Watched returns the tenant's routers for somebody who looks after their silence. A feed that wrote nothing since
// silentSince has ended, and only the server that had it could have said so.
func (BGPRouters) Watched(ctx context.Context, s tenancy.Scope, silentSince time.Time) ([]BGPWatchedRouter, error) {
	if _, err := s.Q.Exec(ctx, `UPDATE bgp_routers SET connected_at = NULL, lost_at = heard_at WHERE tenant_id = $1 AND connected_at IS NOT NULL AND heard_at < $2`,
		s.Tenant.String(), silentSince); err != nil {
		return nil, err
	}
	rows, err := s.Q.Query(ctx, `SELECT r.id::text, r.name, r.connected_at, r.lost_at, r.loss_told, COALESCE(NULLIF(a.name, ''), a.hostname, ''),
		    COALESCE(a.last_seen_at > now() - interval '5 minutes', false)
		  FROM bgp_routers r LEFT JOIN agents a ON a.tenant_id = r.tenant_id AND a.id = r.agent_id WHERE r.tenant_id = $1 ORDER BY r.name, r.id`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	at := map[string]int{}
	routers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BGPWatchedRouter, error) {
		var r BGPWatchedRouter
		err := row.Scan(&r.ID, &r.Name, &r.ConnectedAt, &r.LostAt, &r.LossTold, &r.Agent, &r.AgentOnline)
		at[r.ID] = len(at)
		return r, err
	})
	if err != nil || len(routers) == 0 {
		return nil, err
	}
	rows, err = s.Q.Query(ctx, `SELECT router_id::text, id, address, asn, up_since, down_since, down_reason, down_told FROM bgp_router_neighbors WHERE tenant_id = $1 ORDER BY id`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	var router string
	var asn int64
	var n BGPWatchedNeighbor
	_, err = pgx.ForEachRow(rows, []any{&router, &n.ID, &n.Address, &asn, &n.UpSince, &n.DownSince, &n.DownReason, &n.DownTold}, func() error {
		if i, ok := at[router]; ok {
			n.ASN = uint32(asn) //nolint:gosec // the table allows 0 to 4294967295
			routers[i].Neighbors = append(routers[i].Neighbors, n)
		}
		return nil
	})
	return routers, err
}

// BGPRouterTold is what somebody has been told about the silence of routers and neighbors, or about their return.
type BGPRouterTold struct {
	Routers   map[string]bool // whether the router is lost, by its ID
	Neighbors map[string]map[int32]bool
}

// Told notes that.
func (BGPRouters) Told(ctx context.Context, s tenancy.Scope, told BGPRouterTold) error {
	for id, lost := range told.Routers {
		if _, err := s.Q.Exec(ctx, `UPDATE bgp_routers SET loss_told = $3 WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), id, lost); err != nil {
			return err
		}
	}
	for router, neighbors := range told.Neighbors {
		for id, down := range neighbors {
			if _, err := s.Q.Exec(ctx, `UPDATE bgp_router_neighbors SET down_told = $4 WHERE tenant_id = $1 AND router_id = $2 AND id = $3`, s.Tenant.String(), router, id, down); err != nil {
				return err
			}
		}
	}
	return nil
}
