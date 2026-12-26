// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// BGPRouterChange is what happened to one route of a router: it came, it went, or it leads another way.
type BGPRouterChange struct {
	Previous, Current *BGPRouterRoute
	Reason            string // why the session with the neighbor ended, if that took the route away
}

func (c BGPRouterChange) route() *BGPRouterRoute { return cmp.Or(c.Current, c.Previous) }

// Compare orders changes by network, neighbor and view.
func (c BGPRouterChange) Compare(o BGPRouterChange) int {
	a, b := c.route(), o.route()
	return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()),
		cmp.Compare(a.NeighborID, b.NeighborID), cmp.Compare(a.View, b.View), cmp.Compare(a.PathID, b.PathID))
}

// BGPRouterSource says which router told of a route, and how.
type BGPRouterSource struct {
	Router      string       `json:"router"`
	RouterID    string       `json:"router_id"`
	Neighbor    string       `json:"neighbor,omitempty"`
	NeighborASN uint32       `json:"neighbor_asn"`
	Table       string       `json:"table,omitempty"`
	View        string       `json:"view"`
	Prefix      netip.Prefix `json:"prefix"`
	Since       time.Time    `json:"since"`
	Reason      string       `json:"reason,omitempty"`
}

// SourceRouter is the kind of a path that an own router told of, through the agent beside it.
const SourceRouter = "router"

// baselineAge tells a route that was there before from one that has just come.
const baselineAge = 2 * time.Minute

// RecordRouter keeps what happened to the routes of one router to a watched prefix and to parts of it.
func (BGPVisibility) RecordRouter(ctx context.Context, sc tenancy.Scope, monitor BGPVisibilityMonitor, router BGPRouter, changes []BGPRouterChange, now time.Time) error {
	for i, c := range changes {
		r, kind, at := c.route(), "path_change", now
		switch {
		case c.Current == nil:
			kind = "withdrawal"
		case c.Previous == nil && now.Sub(r.Since) > baselineAge:
			kind = "baseline"
		case c.Previous == nil:
			kind = "announcement"
		}
		if c.Current != nil && kind != "baseline" && r.Since.After(monitor.CreatedAt) {
			at = r.Since
		}
		source, err := json.Marshal(BGPRouterSource{Router: router.Name, RouterID: router.ID, Neighbor: r.Neighbor, NeighborASN: r.NeighborASN, Table: r.Table,
			View: r.View, Prefix: r.Prefix, Since: r.Since, Reason: c.Reason})
		if err != nil {
			return err
		}
		previous, err := routerPathStage(c.Previous)
		if err != nil {
			return err
		}
		current, err := routerPathStage(c.Current)
		if err != nil {
			return err
		}
		if kind == "baseline" {
			previous = nil
		}
		who := SourceRouter + "/" + router.ID + "/" + strconv.Itoa(int(r.NeighborID)) + "/" + r.View
		digest := crypto.Hash([]byte(who + "|" + kind + "|" + at.Format(time.RFC3339Nano) + "|" + strconv.Itoa(i) + "|" + string(source)))
		if _, err := sc.Q.Exec(ctx, `INSERT INTO bgp_as_path_history (tenant_id, monitor_id, source_kind, vantage_key, source_epoch, event_digest, observed_at, event_kind,
			  original, previous_path, current_path, has_path_id, path_id, collector_agent_id, source_ref, source_sequence, source_operation)
			VALUES ($1, $2, 'router', $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10::jsonb, $11, $12, $13, $14, $15, $16)
			ON CONFLICT (tenant_id, monitor_id, source_kind, vantage_key, source_epoch, source_sequence, source_operation, event_digest) DO NOTHING`,
			sc.Tenant.String(), monitor.ID, hex.EncodeToString(crypto.Hash([]byte(who))), strconv.FormatInt(router.feed, 10), digest, at, kind, source, previous, current,
			r.PathID != 0, int64(r.PathID), router.AgentID, router.Name, now.UnixMicro(), i); err != nil {
			return err
		}
	}
	return nil
}

// routerPathStage writes a path the way the history keeps the others.
func routerPathStage(r *BGPRouterRoute) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	stage := struct {
		Segments []bgp.ASPathSegment `json:"segments"`
		NextHops []string            `json:"next_hops,omitempty"`
	}{Segments: []bgp.ASPathSegment{}}
	if len(r.Path) > 0 {
		stage.Segments = append(stage.Segments, bgp.ASPathSegment{Kind: bgp.ASPathSequence, Values: r.Path})
	}
	if r.NextHop != "" {
		stage.NextHops = []string{r.NextHop}
	}
	return json.Marshal(stage)
}

// KnowsRouter says whether the history of a watch has something of a router already.
func (BGPVisibility) KnowsRouter(ctx context.Context, sc tenancy.Scope, monitor, router string) (known bool, err error) {
	err = sc.Q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bgp_as_path_history WHERE tenant_id = $1 AND monitor_id = $2 AND source_kind = 'router' AND source_ref = $3)`,
		sc.Tenant.String(), monitor, router).Scan(&known)
	return known, err
}
