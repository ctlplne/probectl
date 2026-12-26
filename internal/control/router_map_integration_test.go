// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	gouuid "github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

// The map of networks stayed empty beside a router that told all its routes: they went there by way of the message bus,
// on the lane that strict separation of the tenants refuses.
func TestTheMapShowsWhatTheOwnRoutersKnow(t *testing.T) {
	recording, err := os.ReadFile("../bgp/testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	log := slog.New(slog.DiscardHandler)
	router := &recordedRouter{t: t, said: recording, clock: time.Unix(1798262616, 0).UTC(), tenant: owner, agent: gouuid.NewString()}
	watch := NewRouterWatch(f.pool, func() opendata.RPKISnapshot { return opendata.RPKISnapshot{} }, 10*time.Minute, nil, log)
	router.feeds = NewRouterFeeds(f.pool, watch, log)
	drawn := NewRouterMap(f.pool, topology.NewIndexedStore(), log)
	shows := func(tenant string) (networks []string) {
		t.Helper()
		if err := drawn.round(t.Context()); err != nil {
			t.Fatal(err)
		}
		graph, err := drawn.topo.ForTenant(tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range graph.Latest().Edges {
			networks = append(networks, e.From+" "+e.To)
		}
		slices.Sort(networks)
		return networks
	}
	expect := func(when string, want ...string) {
		t.Helper()
		if got := shows(owner); !slices.Equal(got, want) {
			t.Errorf("%s the map shows\n %q, want\n %q", when, got, want)
		}
		if got := shows(other); len(got) != 0 {
			t.Errorf("%s the map of another tenant shows %q", when, got)
		}
	}
	const ours, stranger = "as:64510 prefix:198.51.100.0/24", "as:64666 prefix:198.51.100.0/25"
	table := []string{"as:64501 prefix:2001:db8:20::/48", "as:64501 prefix:203.0.113.0/24", ours, "as:64510 prefix:2001:db8:51::/48",
		"as:64810 prefix:198.18.10.0/24", "as:64810 prefix:2001:db8:10::/48"}

	expect("before a router tells anything")
	router.open("")
	router.until(tableTold)
	expect("with its table", table...)
	router.until(strangerCame)
	expect("while a stranger announces a part of our network", slices.Insert(slices.Clone(table), 4, stranger)...)

	// A router with the table of the internet leaves room for everything else.
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.BGPVisibility{}).SaveMonitor(ctx, sc, store.BGPVisibilityMonitor{Prefix: netip.MustParsePrefix("198.51.100.0/24"),
			MinimumVisibleBasisPoints: 8000, ExpectedOrigins: []uint32{64510}, AlertOnOrigin: true})
		return err
	})
	drawn.networks = 3
	expect("of a router with many networks", ours, stranger)
	drawn.networks = routerMapNetworks

	router.until(otherWay)
	router.until(strangerLeft)
	expect("when the stranger is gone", table...)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `DELETE FROM bgp_routers`)
		return err
	})
	expect("when the router is forgotten")
}
