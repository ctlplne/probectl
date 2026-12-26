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
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/bgp"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	routerBatch = 2000 // routes in one transaction
	// A router says nothing more about a neighbor that is gone, and some never say that a table is complete. After this
	// time of a feed, whatever an earlier one left behind and this one did not repeat is over.
	routerSettles = 10 * time.Minute
	// routerRoutesKept bounds the routes of one router. All routes to watched networks are kept beyond it.
	routerRoutesKept = 1_000_000
)

// errRouterElsewhere ends a feed whose router has connected anew meanwhile.
var errRouterElsewhere = errors.New("the router speaks through another connection now")

// RouterFeeds takes what the tenants' own routers say about their routes, keeps what they have now, and compares it
// with the watched networks as it arrives.
type RouterFeeds struct {
	pool    *pgxpool.Pool
	watch   *RouterWatch
	publish bgp.Publisher // for the map of networks; nil leaves it out
	log     *slog.Logger
	now     func() time.Time
	kept    int64
}

// NewRouterFeeds builds the receiver of the routers' feeds.
func NewRouterFeeds(pool *pgxpool.Pool, watch *RouterWatch, publish bgp.Publisher, log *slog.Logger) *RouterFeeds {
	return &RouterFeeds{pool: pool, watch: watch, publish: publish, log: log, now: time.Now, kept: routerRoutesKept}
}

// routerFeed is the connection of one router.
type routerFeed struct {
	*RouterFeeds
	tenant          tenancy.ID
	agent, source   string
	reader          *bgp.RouterFeed
	began           time.Time
	name, about     string
	router          store.BGPRouter
	number          int64 // of this connection
	neighbors       map[bgp.RouterNeighbor]int32
	routes          int64 // that are kept
	waiting         []bgp.RouterStatement
	weight          int
	unreadable      int64
	settled, closed bool
}

// OpenRoutes begins the feed of one router.
func (f *RouterFeeds) OpenRoutes(_ context.Context, tenant, agent, source, resume string) (agenttransport.RouteFeed, error) {
	if tenant == "" || agent == "" {
		return nil, tenancy.ErrNoTenant
	}
	if addr, err := netip.ParseAddr(source); err == nil {
		source = addr.Unmap().String()
	} else {
		source = ""
	}
	feed := &routerFeed{RouterFeeds: f, tenant: tenancy.ID(tenant), agent: agent, source: source, reader: bgp.NewRouterFeed(), began: f.now(),
		neighbors: map[bgp.RouterNeighbor]int32{}}
	if id, number, ok := strings.Cut(resume, "/"); ok {
		if n, err := strconv.ParseInt(number, 10, 64); err == nil {
			feed.router.ID, feed.number = id, n
		}
	}
	return feed, nil
}

// Take reads whole messages, and writes when enough has come together.
func (f *routerFeed) Take(ctx context.Context, messages [][]byte) error {
	for _, message := range messages {
		said, err := f.reader.Read(ctx, message)
		if err != nil {
			return err
		}
		for _, s := range said {
			switch s.Kind {
			case bgp.RouterNamed:
				f.name, f.about = s.Name, s.Description
				continue
			case bgp.RoutesUnreadable:
				f.unreadable++
				continue
			}
			f.waiting = append(f.waiting, s)
			f.weight += 1 + len(s.Announced) + len(s.Withdrawn)
		}
		if f.weight >= routerBatch {
			if err := f.write(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// Settle writes what waits, and notes that the router is there.
func (f *routerFeed) Settle(ctx context.Context) error { return f.write(ctx) }

// End writes what waits. It notes that the router is gone, or returns the name under which its feed goes on.
func (f *routerFeed) End(ctx context.Context, goesOn bool) (string, error) {
	if f.closed {
		return "", nil
	}
	f.closed = true
	var err error
	if goesOn || len(f.waiting) > 0 {
		err = f.write(ctx)
	}
	if goesOn && err == nil {
		return f.router.ID + "/" + strconv.FormatInt(f.number, 10), nil
	}
	if f.router.Name == "" {
		return "", err // it never came as far as a name
	}
	return "", cmp.Or(f.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.BGPRouters{}).Disconnect(ctx, sc, f.router.ID, f.number, f.now())
	}), err)
}

func (f *routerFeed) inTenant(ctx context.Context, do func(context.Context, tenancy.Scope) error) error {
	ctx = tenancy.WithTenant(ctx, f.tenant)
	return tenancy.InTenant(ctx, f.pool, func(ctx context.Context, sc tenancy.Scope) error {
		if err := tenancy.AcquireTenantWriteLease(ctx, sc); err != nil {
			return err
		}
		return do(ctx, sc)
	})
}

// write puts everything that waits into the database, compares the watched networks before and after, and tells who
// asked for it. All of that is one transaction: what was told is what is there.
func (f *routerFeed) write(ctx context.Context) error {
	said, unreadable := f.waiting, f.unreadable
	f.waiting, f.weight, f.unreadable = nil, 0, 0
	var fresh []bgp.Event
	var told []toldIncident
	err := f.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		fresh, told = nil, nil
		now := f.now().UTC()
		if err := f.connect(ctx, sc, now); err != nil {
			return err
		}
		b := routerWriting{feed: f, sc: sc, now: now}
		watching, err := f.watch.begin(ctx, sc, f.router)
		if err != nil {
			return err
		}
		b.watching = watching
		if !f.settled && now.Sub(f.began) > routerSettles {
			more, err := (store.BGPRouters{}).Settle(ctx, sc, f.router.ID, f.number, now)
			if err != nil {
				return err
			}
			f.routes -= more
			f.settled, b.touched = true, true
		}
		for _, s := range said {
			if err := b.take(ctx, s); err != nil {
				return err
			}
		}
		if err := b.apply(ctx); err != nil {
			return err
		}
		if here, err := (store.BGPRouters{}).Heard(ctx, sc, f.router.ID, f.number, unreadable, b.leftOut, now); err != nil || !here {
			return cmp.Or(err, errRouterElsewhere)
		}
		fresh = b.fresh
		if b.touched {
			told, err = watching.finish(ctx, sc, f.router, now)
		}
		return err
	})
	if err != nil {
		return err
	}
	f.watch.observe(ctx, f.tenant, told)
	f.show(ctx, fresh)
	return nil
}

// connect notes the router at its first word, or goes on with the feed that it resumes.
func (f *routerFeed) connect(ctx context.Context, sc tenancy.Scope, now time.Time) error {
	if f.router.Name != "" {
		return nil
	}
	routers := store.BGPRouters{}
	if f.router.ID != "" {
		router, err := routers.Resume(ctx, sc, f.router.ID, f.agent, f.number, now)
		if err != nil {
			return err
		}
		f.router = router
		for _, n := range router.Neighbors {
			address, _ := netip.ParseAddr(n.Address)
			f.neighbors[bgp.RouterNeighbor{Address: address, ASN: n.ASN, Table: n.Table}] = n.ID
		}
	} else {
		name := cmp.Or(f.name, f.source, "router")
		router, number, err := routers.Connect(ctx, sc, f.agent, name, f.source, f.about, now)
		if err != nil {
			return err
		}
		f.router, f.number = router, number
	}
	var err error
	f.routes, err = routers.Count(ctx, sc, f.router.ID)
	return err
}

// show puts new routes on the map of networks. They are there for people to look at, so a full bus loses them.
func (f *routerFeed) show(ctx context.Context, events []bgp.Event) {
	if f.publish == nil {
		return
	}
	for _, event := range events {
		if err := bgp.PublishEvent(ctx, f.publish, event); err != nil {
			f.log.Warn("a new route is missing on the map of networks", "tenant_id", f.tenant.String(), "router", f.router.Name, "error", err.Error())
			return
		}
	}
}

// routerWriting is one transaction of a feed.
type routerWriting struct {
	feed     *routerFeed
	sc       tenancy.Scope
	now      time.Time
	watching *watching
	changes  []store.BGPRouteChange
	touched  bool // a watched network may have changed
	leftOut  int64
	fresh    []bgp.Event
}

func (b *routerWriting) take(ctx context.Context, s bgp.RouterStatement) error {
	f, routers := b.feed, store.BGPRouters{}
	at := b.clock(s.At)
	switch s.Kind {
	case bgp.NeighborUp:
		if err := b.apply(ctx); err != nil {
			return err
		}
		id, err := routers.NeighborUp(ctx, b.sc, f.router.ID, f.number, s.Neighbor, at)
		f.neighbors[s.Neighbor] = id
		return err
	case bgp.NeighborDown:
		if err := b.apply(ctx); err != nil {
			return err
		}
		id, known := f.neighbors[s.Neighbor]
		if !known {
			return nil
		}
		delete(f.neighbors, s.Neighbor)
		b.touched = true
		b.watching.because = s
		more, err := routers.NeighborDown(ctx, b.sc, f.router.ID, id, s.Reason, at)
		f.routes -= more
		return err
	case bgp.TableComplete:
		if err := b.apply(ctx); err != nil {
			return err
		}
		view, id := routerView(s.View), f.neighbors[s.Neighbor]
		if view == "" || id == 0 {
			return nil
		}
		more, err := routers.TableTold(ctx, b.sc, f.router.ID, id, view, 2*int(s.Family.AFI)+2, f.number)
		f.routes -= more
		b.touched = b.touched || more > 0
		return err
	case bgp.RoutesChanged:
		return b.routes(ctx, s, at)
	}
	return nil
}

func (b *routerWriting) routes(ctx context.Context, s bgp.RouterStatement, at time.Time) error {
	f, view := b.feed, routerView(s.View)
	id := f.neighbors[s.Neighbor]
	if view == "" || id == 0 {
		return nil
	}
	path, origin := pathOf(s)
	hop := ""
	if s.NextHop.IsValid() && !s.NextHop.IsUnspecified() {
		hop = s.NextHop.Unmap().String()
	}
	for _, gone := range s.Withdrawn {
		b.touched = b.touched || b.watching.about(gone.Prefix)
		b.changes = append(b.changes, store.BGPRouteChange{NeighborID: id, View: view, Prefix: gone.Prefix, PathID: gone.PathID, Gone: true})
	}
	for _, route := range s.Announced {
		watched := b.watching.about(route.Prefix)
		if f.routes >= f.kept && !watched {
			b.leftOut++
			continue
		}
		b.touched = b.touched || watched
		b.changes = append(b.changes, store.BGPRouteChange{NeighborID: id, View: view, Prefix: route.Prefix, PathID: route.PathID,
			Origin: origin, Path: path, NextHop: hop, Since: at})
	}
	if len(b.changes) < routerBatch {
		return nil
	}
	return b.apply(ctx)
}

// apply writes the routes that came together.
func (b *routerWriting) apply(ctx context.Context) error {
	if len(b.changes) == 0 {
		return nil
	}
	f, changes := b.feed, b.changes
	b.changes = nil
	fresh, more, err := (store.BGPRouters{}).Apply(ctx, b.sc, f.router.ID, f.number, changes)
	if err != nil {
		return err
	}
	f.routes += more
	if f.publish == nil {
		return nil
	}
	who := make(map[int32]bgp.RouterNeighbor, len(f.neighbors))
	for n, id := range f.neighbors {
		who[id] = n
	}
	for _, i := range fresh {
		c := changes[i]
		n := who[c.NeighborID]
		if n.Itself() || len(c.Path) == 0 {
			continue // the neighbor's own word is there, too
		}
		b.fresh = append(b.fresh, bgp.Event{TenantID: f.tenant.String(), EventType: "route_observation", Severity: "info", Prefix: c.Prefix.String(),
			NewOriginASN: c.Origin, NewASPath: c.Path, RPKIStatus: "unknown", Collector: f.router.Name, PeerASN: n.ASN, PeerAddress: n.Address.String(),
			Message: fmt.Sprintf("%s has a route to %s from AS%d", f.router.Name, c.Prefix, c.Origin), DetectedAtUnixNano: b.now.UnixNano()})
	}
	return nil
}

// clock takes the time that a router names if it can be true.
func (b *routerWriting) clock(at time.Time) time.Time {
	if at.IsZero() || at.After(b.now) {
		return b.now
	}
	return at.UTC()
}

// routerView names how far a route got. What the router tells others is no route of its own.
func routerView(view bgp.BMPRouteView) string {
	switch view {
	case bgp.BMPAdjRIBInPrePolicy:
		return store.RouteHeard
	case bgp.BMPAdjRIBInPostPolicy:
		return store.RouteAccepted
	case bgp.BMPLocRIB:
		return store.RouteChosen
	}
	return ""
}

// pathOf returns the networks on the way, the nearest first, and the one that announces the route. That one is 0 when
// the path ends in a set, which names several. A route without a path begins in the network of whoever gave it.
func pathOf(s bgp.RouterStatement) (path []uint32, origin uint32) {
	for _, segment := range s.Path {
		if segment.Kind == bgp.ASPathSequence || segment.Kind == bgp.ASPathSet {
			path = append(path, segment.Values...)
		}
	}
	if len(path) == 0 {
		return []uint32{}, s.Neighbor.ASN
	}
	facts := bgp.SummarizeASPath(s.Path)
	if facts.OriginAmbiguous || len(facts.PossibleOrigins) == 0 {
		return path, 0
	}
	return path, facts.PossibleOrigins[0]
}

// asPathText writes a path as people do: AS64501 AS64900 AS64666.
func asPathText(path []uint32) string {
	parts := make([]string, len(path))
	for i, asn := range path {
		parts[i] = "AS" + strconv.FormatUint(uint64(asn), 10)
	}
	return strings.Join(parts, " ")
}

func sortedNetworks(asns map[uint32]bool) []uint32 {
	out := make([]uint32, 0, len(asns))
	for asn := range asns {
		out = append(out, asn)
	}
	slices.Sort(out)
	return out
}
