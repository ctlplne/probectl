// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	bgpRoutesMost = 1000 // routes in one answer
	// bgpRoutesPatience bounds the comparison of a whole table with the signed route origins.
	bgpRoutesPatience = 30 * time.Second
)

// handleListBGPRouters serves GET /v1/bgp/routers: the tenant's own routers that tell their routes to an agent beside
// them, and their neighbors.
func (s *Server) handleListBGPRouters(w http.ResponseWriter, r *http.Request) error {
	routers := []store.BGPRouter{}
	if s.pool != nil {
		if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
			found, err := (store.BGPRouters{}).List(ctx, sc)
			routers = append(routers, found...)
			return err
		}); err != nil {
			return err
		}
		if err := s.countRouterPrefixes(r, routers); err != nil {
			return err
		}
		if !s.permitted(r.Context(), auth.PrincipalFrom(r.Context()), permAgentRead) {
			for i := range routers { // the ID is in the routes as well, and says nothing by itself
				routers[i].Agent, routers[i].AgentOnline = "", nil
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": routers, "bgp_running": anyConnected(routers)})
	return nil
}

// routerPrefixes keeps how many prefixes the neighbors of a tenant's routers gave. An open page asks every 30 seconds, and
// counting the table of the whole internet takes a second: it is counted anew once 20 times as long has gone by.
type routerPrefixes struct {
	mu      sync.Mutex
	tenants map[string]countedPrefixes
	fill    singleflight.Group
}

type countedPrefixes struct {
	until  time.Time
	counts map[string]map[int32]int64
}

func (s *Server) countRouterPrefixes(r *http.Request, routers []store.BGPRouter) error {
	if len(routers) == 0 {
		return nil
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	c := &s.routerPrefixes
	c.mu.Lock()
	known := c.tenants[tenant]
	c.mu.Unlock()
	if time.Now().After(known.until) {
		found, err, _ := c.fill.Do(tenant, func() (any, error) {
			// Others may wait for this answer when the one who asked first has left.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), bgpRoutesPatience)
			defer cancel()
			began := time.Now()
			var fresh countedPrefixes
			err := s.inTenantID(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) (err error) {
				fresh.counts, err = (store.BGPRouters{}).Prefixes(ctx, sc)
				return err
			})
			if err != nil {
				return nil, err
			}
			fresh.until = time.Now().Add(20 * time.Since(began))
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.tenants == nil || len(c.tenants) > 1000 { // it is a cache, and other tenants fill it again
				c.tenants = map[string]countedPrefixes{}
			}
			c.tenants[tenant] = fresh
			return fresh, nil
		})
		if err != nil {
			return err
		}
		known = found.(countedPrefixes)
	}
	for i := range routers {
		for j := range routers[i].Neighbors {
			routers[i].Neighbors[j].Prefixes = known.counts[routers[i].ID][routers[i].Neighbors[j].ID]
		}
	}
	return nil
}

// anyConnected says whether some router tells its routes now. Without one, an empty answer is no good news.
func anyConnected(routers []store.BGPRouter) bool {
	return slices.ContainsFunc(routers, func(r store.BGPRouter) bool { return r.ConnectedAt != nil })
}

// handleRemoveBGPRouter serves DELETE /v1/bgp/routers/{id}, for a router that is no more.
func (s *Server) handleRemoveBGPRouter(w http.ResponseWriter, r *http.Request) error {
	if s.pool == nil || s.routerWatch == nil {
		return apierror.Unavailable("the routes of routers are not kept here")
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	switch err := s.routerWatch.Forget(r.Context(), tenancy.ID(tenant), r.PathValue("id")); {
	case errors.Is(err, store.ErrBGPRouterConnected):
		return apierror.Conflict("the router is connected; remove the BMP target from it first")
	case err != nil:
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// bgpRoute is a route that one of the tenant's own routers has.
type bgpRoute struct {
	RouterID        string       `json:"router_id"`
	Router          string       `json:"router"`
	RouterConnected bool         `json:"router_connected"`
	RouterHeardAt   time.Time    `json:"router_heard_at"`
	Prefix          netip.Prefix `json:"prefix"`
	// Neighbor is who gives the route to the router. It is empty for a network of the router's own.
	Neighbor    string    `json:"neighbor,omitempty"`
	NeighborASN uint32    `json:"neighbor_asn,omitempty"`
	Table       string    `json:"table,omitempty"`
	Origin      uint32    `json:"origin"` // who announces it; 0 if the path does not say
	Path        []uint32  `json:"path"`
	NextHop     string    `json:"next_hop,omitempty"`
	Since       time.Time `json:"since"` // of this path
	// Used says whether the router sends its own traffic this way. It is absent if the router does not tell what it
	// chose for this network. Some versions leave that out until the next change.
	Used *bool  `json:"used,omitempty"`
	RPKI string `json:"rpki"`
	// Signed are the signed route origins that the route breaks.
	Signed []opendata.RPKIVRP `json:"signed,omitempty"`
}

// signedOrigins says what routes are compared with.
type signedOrigins struct {
	On      bool       `json:"on"`
	Current bool       `json:"current"`
	AsOf    *time.Time `json:"as_of,omitempty"`
	Records int64      `json:"records"`
}

type bgpRoutes struct {
	Items         []bgpRoute    `json:"items"`
	Running       bool          `json:"bgp_running"` // some router tells its routes now
	Truncated     bool          `json:"truncated"`
	SignedOrigins signedOrigins `json:"signed_origins"`
	// Compared is how many announcements were compared with the signed route origins, and Invalid how many break them.
	Compared *int64 `json:"compared,omitempty"`
	Invalid  *int64 `json:"invalid,omitempty"`
}

// handleBGPRoutes serves GET /v1/bgp/routes: what the tenant's own routers know about a network, or which of their
// routes break the signed route origins.
func (s *Server) handleBGPRoutes(w http.ResponseWriter, r *http.Request) error {
	network, rpki := strings.TrimSpace(r.URL.Query().Get("network")), r.URL.Query().Get("rpki")
	var asked netip.Prefix
	switch {
	case (network == "") == (rpki == ""):
		return apierror.Validation("ask for a network, or for rpki=invalid")
	case rpki != "" && rpki != "invalid":
		return apierror.Validation("rpki can be invalid, and nothing else")
	case network != "":
		var ok bool
		if asked, ok = networkMeant(network); !ok {
			return apierror.Validation("network must be an address, or a prefix such as 192.0.2.0/24")
		}
	}
	tenant, err := s.principalTenant(r)
	if err != nil {
		return err
	}
	list := s.openDataEnricher.RPKI(time.Now())
	out := bgpRoutes{Items: []bgpRoute{}, SignedOrigins: signedOrigins{On: list.Enabled, Current: list.Current, Records: list.Records}}
	if !list.ObservedAt.IsZero() {
		out.SignedOrigins.AsOf = &list.ObservedAt
	}
	if s.pool == nil {
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), bgpRoutesPatience)
	defer cancel()
	if s.fairnessGate != nil {
		release, err := s.fairnessGate.BeginQuery(ctx, tenant)
		if err != nil {
			return err
		}
		defer release()
	}
	err = s.inTenant(r.WithContext(ctx), func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err != nil || len(routers) == 0 {
			return err
		}
		out.Running = anyConnected(routers)
		var found []store.BGPRouterRoute
		if asked.IsValid() {
			found, err = routesTo(ctx, sc, asked)
		} else {
			found, err = brokenRoutes(ctx, sc, list, &out)
		}
		if err != nil {
			return err
		}
		out.Items = append(out.Items, routesToShow(ctx, list, found)...)
		return nil
	})
	if errors.Is(err, context.DeadlineExceeded) {
		return apierror.Unavailable("comparing all routes took too long; ask for one network")
	}
	if err != nil {
		return err
	}
	if !asked.IsValid() {
		out.Items = slices.DeleteFunc(out.Items, func(r bgpRoute) bool { return r.RPKI != "invalid" })
	}
	if len(out.Items) > bgpRoutesMost {
		out.Items, out.Truncated = out.Items[:bgpRoutesMost], true
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// networkMeant reads an address or a prefix.
func networkMeant(text string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(text); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(text)
	return prefix.Masked(), err == nil
}

// routesTo reads the routes to a network and to its parts. A network without a route of its own is reached by the
// smallest one around it.
func routesTo(ctx context.Context, sc tenancy.Scope, network netip.Prefix) ([]store.BGPRouterRoute, error) {
	inside, err := (store.BGPRouters{}).Around(ctx, sc, "", []netip.Prefix{network}, 2*bgpRoutesMost)
	if err != nil || slices.ContainsFunc(inside, func(r store.BGPRouterRoute) bool { return r.Prefix == network }) {
		return inside, err
	}
	around, err := (store.BGPRouters{}).Covering(ctx, sc, network)
	return append(around, inside...), err
}

// brokenRoutes reads the routes that break the signed route origins.
func brokenRoutes(ctx context.Context, sc tenancy.Scope, list opendata.RPKISnapshot, out *bgpRoutes) ([]store.BGPRouterRoute, error) {
	var compared, invalid int64
	out.Compared, out.Invalid = &compared, &invalid
	if !list.Current {
		return nil, nil
	}
	var broken []netip.Prefix
	if err := (store.BGPRouters{}).Origins(ctx, sc, func(o store.BGPOriginated) error {
		compared++
		if originVerdict(ctx, list, o.Prefix, o.Origin) != "invalid" {
			return ctx.Err()
		}
		if invalid++; len(broken) < bgpRoutesMost {
			broken = append(broken, o.Prefix)
		}
		return ctx.Err()
	}); err != nil {
		return nil, err
	}
	out.Truncated = invalid > int64(len(broken))
	return (store.BGPRouters{}).Exactly(ctx, sc, broken, 4*bgpRoutesMost)
}

// routesToShow puts what a router chose together with who gave it the route. A route that its rules let through is there
// twice, as it was heard and as it was accepted.
func routesToShow(ctx context.Context, list opendata.RPKISnapshot, routes []store.BGPRouterRoute) []bgpRoute {
	type table struct {
		router string
		prefix netip.Prefix
	}
	tells, chosen := map[table]bool{}, map[table][]store.BGPRouterRoute{}
	for _, r := range routes {
		if r.View == store.RouteChosen {
			tells[table{r.RouterID, r.Prefix}] = true
			chosen[table{r.RouterID, r.Prefix}] = append(chosen[table{r.RouterID, r.Prefix}], r)
		}
	}
	var out []bgpRoute
	show := func(r store.BGPRouterRoute, used *bool) {
		shown := bgpRoute{RouterID: r.RouterID, Router: r.Router, RouterConnected: r.RouterConnected, RouterHeardAt: r.RouterHeardAt, Prefix: r.Prefix,
			Neighbor: r.Neighbor, Table: r.Table, Origin: r.Origin, Path: r.Path, NextHop: r.NextHop, Since: r.Since, Used: used, RPKI: "unknown"}
		if r.Neighbor != "" {
			shown.NeighborASN = r.NeighborASN
		}
		if r.Origin != 0 {
			shown.RPKI, shown.Signed = originVerdict(ctx, list, r.Prefix, r.Origin), signedFor(ctx, list, r.Prefix, r.Origin)
		}
		out = append(out, shown)
	}
	for i, r := range routes {
		if r.View == store.RouteChosen || slices.ContainsFunc(routes[:i], func(o store.BGPRouterRoute) bool {
			return o.RouterID == r.RouterID && o.NeighborID == r.NeighborID && o.Prefix == r.Prefix && o.PathID == r.PathID && slices.Equal(o.Path, r.Path)
		}) {
			continue
		}
		var used *bool
		if tells[table{r.RouterID, r.Prefix}] {
			ways := chosen[table{r.RouterID, r.Prefix}]
			at := slices.IndexFunc(ways, func(c store.BGPRouterRoute) bool {
				return slices.Equal(c.Path, r.Path) && (c.NextHop == r.NextHop || c.NextHop == "" || r.NextHop == "")
			})
			yes := at >= 0
			if used = &yes; yes {
				chosen[table{r.RouterID, r.Prefix}] = slices.Delete(slices.Clone(ways), at, at+1)
			}
		}
		show(r, used)
	}
	yes := true
	for _, r := range routes { // networks of the router's own, and choices whose neighbor does not tell
		if r.View == store.RouteChosen && slices.ContainsFunc(chosen[table{r.RouterID, r.Prefix}], func(c store.BGPRouterRoute) bool { return c.PathID == r.PathID && slices.Equal(c.Path, r.Path) }) {
			show(r, &yes)
		}
	}
	slices.SortStableFunc(out, func(a, b bgpRoute) int {
		return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()), cmp.Compare(a.Router, b.Router),
			cmp.Compare(rank(a.Used), rank(b.Used)))
	})
	return out
}

// rank puts the routes that a router uses first.
func rank(used *bool) int {
	if used != nil && *used {
		return 0
	}
	return 1
}

// ownRoutes are the routes of the tenant's routers to the watched prefixes.
type ownRoutes struct {
	routers []store.BGPRouter
	routes  []store.BGPRouterRoute
}

func readOwnRoutes(ctx context.Context, sc tenancy.Scope, monitors []store.BGPVisibilityMonitor) (out ownRoutes, err error) {
	if out.routers, err = (store.BGPRouters{}).List(ctx, sc); err != nil || len(out.routers) == 0 || len(monitors) == 0 {
		return out, err
	}
	prefixes := make([]netip.Prefix, len(monitors))
	for i, m := range monitors {
		prefixes[i] = m.Prefix
	}
	out.routes, err = (store.BGPRouters{}).Exactly(ctx, sc, prefixes, watchedRoutesMost)
	return out, err
}

// to says who announces a prefix to each router.
func (o ownRoutes) to(ctx context.Context, prefix netip.Prefix, list opendata.RPKISnapshot) []watchedAtRouter {
	out := make([]watchedAtRouter, 0, len(o.routers))
	for _, router := range o.routers {
		at := watchedAtRouter{RouterID: router.ID, Router: router.Name, Connected: router.ConnectedAt != nil, Origins: []watchedOrigin{},
			TellsOwn: slices.ContainsFunc(router.Neighbors, func(n store.BGPRouterNeighbor) bool { return n.Address == "" })}
		var mine []store.BGPRouterRoute
		for _, r := range o.routes {
			if r.RouterID == router.ID && r.Prefix == prefix {
				mine = append(mine, r)
			}
		}
		for _, r := range mine {
			if r.Origin != 0 && !slices.ContainsFunc(at.Origins, func(w watchedOrigin) bool { return w.ASN == r.Origin }) {
				at.Origins = append(at.Origins, watchedOrigin{ASN: r.Origin, Peers: len(neighborsWith(mine, prefix, r.Origin)), RPKI: originVerdict(ctx, list, prefix, r.Origin)})
			}
		}
		out = append(out, at)
	}
	return out
}

// Forget removes a router that is no more.
func (w *RouterWatch) Forget(ctx context.Context, tenant tenancy.ID, router string) error {
	return w.forget(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) ([]string, error) {
		return []string{router}, (store.BGPRouters{}).Remove(ctx, sc, router)
	})
}

// ForgetUnheard removes the routers beside agents that were deleted. Nobody can hear them any more.
func (w *RouterWatch) ForgetUnheard(ctx context.Context, tenant tenancy.ID) error {
	return w.forget(ctx, tenant, (store.BGPRouters{}).RemoveUnheard)
}

// forget ends what the routers that remove takes away have found, because nobody can see it any more.
func (w *RouterWatch) forget(ctx context.Context, tenant tenancy.ID, remove func(context.Context, tenancy.Scope) ([]string, error)) error {
	var told []toldIncident
	err := w.inTenant(ctx, tenant, func(ctx context.Context, sc tenancy.Scope) error {
		told = nil
		if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('bgp-visibility:'||$1::text,0))`, sc.Tenant.String()); err != nil {
			return err
		}
		gone, err := remove(ctx, sc)
		if err != nil || len(gone) == 0 {
			return err
		}
		monitors, err := (store.BGPVisibility{}).ListMonitors(ctx, sc)
		if err != nil {
			return err
		}
		for _, m := range monitors {
			left := slices.DeleteFunc(slices.Clone(m.Findings), func(f store.BGPOriginFinding) bool {
				return slices.ContainsFunc(gone, func(router string) bool { return f.Collector == routerCollector(router) })
			})
			if len(left) == len(m.Findings) {
				continue
			}
			if err := (store.BGPVisibility{}).SetLook(ctx, sc, m.ID, left, m.Nearby); err != nil {
				return err
			}
		}
		var signals []incident.Signal
		for _, router := range gone {
			ends, err := (store.Incidents{}).UnendedFindings(ctx, sc, routerIDAttr, router)
			if err != nil {
				return err
			}
			for _, end := range ends {
				signals = append(signals, incident.Signal{TenantID: sc.Tenant.String(), Plane: "bgp", Kind: "bgp.over", Severity: incident.SeverityInfo, Ends: true,
					Title: "The router was removed from probectl", Summary: "Nobody sees this any more.", Target: end.Target, Prefix: end.Prefix, OccurredAt: w.now().UTC(),
					Attributes: map[string]string{incident.FindingAttribute: end.Finding, routerIDAttr: router}})
			}
		}
		told, err = w.raise(ctx, sc, signals)
		return err
	})
	if err != nil {
		return err
	}
	w.observe(ctx, tenant, told)
	return nil
}
