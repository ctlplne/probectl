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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	gouuid "github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// An evaluator switched off the agent that carried the router's routes. The watched network still read "Fine", and the
// only message said that some agent was offline.
func TestAWatchThatIsBlindSaysSo(t *testing.T) {
	recording, err := os.ReadFile("../bgp/testdata/feed/frr-10.7.1.bmp")
	if err != nil {
		t.Fatal(err)
	}
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	log := slog.New(slog.DiscardHandler)
	clock := time.Unix(1798262616, 0).UTC()
	watch := NewRouterWatch(f.pool, func() opendata.RPKISnapshot { return opendata.RPKISnapshot{} }, 10*time.Minute, nil, log)
	watch.now = func() time.Time { return clock }
	feeds := NewRouterFeeds(f.pool, watch, log)
	feeds.now = watch.now
	// beside returns a router and the agent that hears it.
	beside := func(tenant, agent string, online bool) *recordedRouter {
		t.Helper()
		router := &recordedRouter{t: t, said: recording, tenant: tenant, agent: gouuid.NewString(), feeds: feeds}
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			seen := time.Now()
			if !online {
				seen = seen.Add(-time.Hour)
			}
			_, err := sc.Q.Exec(ctx, `INSERT INTO agents(tenant_id,id,name,hostname,status,last_seen_at) VALUES($1,$2,$3,$3,'online',$4)`, tenant, router.agent, agent, seen)
			return err
		})
		router.open("")
		router.until(tableTold)
		return router
	}
	watched := func(tenant string, asks bool) {
		t.Helper()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (store.BGPVisibility{}).SaveMonitor(ctx, sc, store.BGPVisibilityMonitor{Prefix: netip.MustParsePrefix("198.51.100.0/24"),
				MinimumVisibleBasisPoints: 8000, ExpectedOrigins: []uint32{64510}, AlertOnOrigin: asks})
			return err
		})
	}
	// silent lets the feed of a router break off and six minutes pass, in which the others go on. It returns since when it
	// is silent, and what the tenant is told.
	silent := func(tenant string, router *recordedRouter, others ...*recordedRouter) (since string, said []string) {
		t.Helper()
		if _, err := router.feed.End(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		since = clock.Format("2 January, 15:04 MST")
		clock = clock.Add(6 * time.Minute)
		for _, r := range others {
			if err := r.feed.Settle(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if err := watch.lookAfter(t.Context(), tenancy.ID(tenant), false); err != nil {
			t.Fatal(err)
		}
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			rows, err := sc.Q.Query(ctx, `SELECT severity || ' ' || kind || ': ' || summary FROM incident_signals WHERE tenant_id = $1 AND occurred_at = $2 ORDER BY 1`, tenant, clock)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var text string
				if err := rows.Scan(&text); err != nil {
					return err
				}
				said = append(said, text)
			}
			return rows.Err()
		})
		return since, said
	}
	expect := func(when, since string, got []string, severity, rest string) {
		t.Helper()
		if want := []string{severity + " bgp.feed_lost: Since " + since + " nobody knows which routes it has, so " + rest}; !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", when, got, want)
		}
	}
	const there = "the watch over your networks is blind there. "

	watched(owner, true)
	first, second := beside(owner, "edge-1", true), beside(owner, "edge-2", false)
	since, said := silent(owner, second, first)
	expect("one of two routers is silent", since, said, "warning", there+"The agent edge-2 beside it is offline: look at that first.")
	since, said = silent(owner, first)
	expect("and the other one, too", since, said, "critical", "nobody watches your networks now, and somebody else's announcement would raise no alarm. The agent edge-1 beside it is online: look at the router first.")

	watched(other, false)
	since, said = silent(other, beside(other, "lonely", true))
	expect("where nobody asked to hear of anything", since, said, "warning", there+"The agent lonely beside it is online: look at the router first.")

	// The agent is deleted. Its router goes with it, and with the router what nobody can see any more.
	f.server.WithRouterWatch(nil)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.Roles{}).AddPermission(ctx, sc, f.roles[owner], permAgentWrite)
	})
	callSeasonalAPI(t, socket, f.tokens[owner], http.MethodDelete, "/v1/agents/"+second.agent, nil, http.StatusNoContent)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err != nil || len(routers) != 1 || routers[0].AgentID != first.agent {
			t.Errorf("after its agent was deleted the routers are %+v (%v)", routers, err)
		}
		// What the other router has not told is still unknown.
		left, err := (store.Incidents{}).UnendedFindings(ctx, sc, "probectl.bgp.router", routers[0].Name)
		if err != nil || len(left) != 1 || left[0].Finding != "feed_lost|"+routers[0].ID {
			t.Errorf("what is not over: %+v (%v)", left, err)
		}
		return nil
	})
	f.in(other, func(ctx context.Context, sc tenancy.Scope) error {
		routers, err := (store.BGPRouters{}).List(ctx, sc)
		if err != nil || len(routers) != 1 {
			t.Errorf("another tenant's routers are %+v (%v)", routers, err)
		}
		return err
	})
}
