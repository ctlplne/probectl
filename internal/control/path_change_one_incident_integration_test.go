// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// traceFrom is an agent of the first tenant that traces the way to a host for one of its tests. A way that moved goes
// through another provider, and is slower.
func (f *roleExplanationAPIFixture) traceFrom(agent, test, host string, moved bool) {
	f.t.Helper()
	ctx, vantage := f.t.Context(), path.AgentVantage(agent)
	round := signalRound("203.0.113.10", "steady")
	round.TargetIP = "203.0.113.10"
	if moved {
		for i, ip := range []string{"198.51.100.1", "198.51.100.2"} {
			round.Hops[i].Nodes[0].IP, round.Links[i].From = ip, ip
		}
		round.Links[0].To = "198.51.100.2"
		round.Hops[2].Nodes[0].RTTMinMs, round.Hops[2].Nodes[0].RTTMaxMs = 44.6, 46
	}
	round.Target, round.Vantage = path.VantageKey(host, vantage), vantage
	at := time.Now().UTC().Truncate(time.Millisecond)
	saving := pathstore.WithReceivedAt(pathstore.WithDiscoveryTest(tenancy.WithTenant(ctx, tenancy.ID(f.tenants[0])), test), at)
	saving, id, err := pathstore.NewDiscoveryRound(saving)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.server.pathStore.Save(saving, f.tenants[0], round); err != nil {
		f.t.Fatal(err)
	}
	f.server.ObserveAgentPathRound(ctx, agenttransport.AgentPathRound{TenantID: f.tenants[0], AgentID: agent, TestID: test, RoundID: id, ReceivedAt: at})
	time.Sleep(3 * time.Millisecond) // the next receipt is a later clock reading
}

// An office lost one of its two lines, and nothing failed. The routes to its four destinations changed within a minute,
// and whoever was on call got four messages about it (DPR-1406). It is one trouble, told once. When the routes turn
// again hours later, that is news.
func TestTheRoutesOfOnePlaceTurnOnce(t *testing.T) {
	f := newPathChangeStorageFixture(t)
	var told []string
	f.server.WithPathChangeObserver(func(_ context.Context, inc *incident.Incident, opened bool) {
		if opened {
			told = append(told, inc.Title)
		}
	})
	agents, hosts, tests := map[string]string{}, []string{"crm.example", "mail.example", "shop.example", "wiki.example"}, map[string]string{}
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		for _, name := range []string{"office-a", "office-b"} {
			id, err := crypto.UUIDv4()
			if err != nil {
				return err
			}
			agents[name] = id
			if _, err := sc.Q.Exec(ctx, `INSERT INTO agents(tenant_id,id,name,hostname) VALUES($1,$2,$3,$3)`, sc.Tenant.String(), id, name); err != nil {
				return err
			}
			for _, host := range hosts {
				test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: name + " " + host, Type: "http", Target: "https://" + host + "/", IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
				if err != nil {
					return err
				}
				tests[name+host] = test.ID
			}
		}
		return nil
	})
	turn := func(name string, moved bool, hosts ...string) {
		for range 2 { // a route has to be seen twice
			for _, host := range hosts {
				f.traceFrom(agents[name], tests[name+host], host, moved)
			}
		}
	}
	incidents := func() (out []string) {
		f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
			list, _, err := (store.Incidents{}).List(ctx, sc, 100)
			for _, inc := range list {
				said := fmt.Sprintf("%s (%d)", inc.Title, inc.SignalCount)
				if inc.Cause != nil {
					said += ": " + inc.Cause.Summary[strings.Index(inc.Cause.Summary, ",")+2:]
				}
				out = append(out, said)
			}
			return err
		})
		slices.Sort(out)
		return out
	}
	for name := range agents {
		turn(name, false, hosts...)
	}
	turn("office-a", true, hosts...)
	turn("office-b", true, "shop.example") // one route alone is told by its destination
	const all = "Several routes from office-a changed (4): crm.example, mail.example, shop.example and wiki.example are reached another way. " +
		"Look at the lines of office-a first: one of them may be lost, and another one carries its traffic."
	if got, want := incidents(), []string{all, "The route to shop.example changed (1)"}; !slices.Equal(got, want) {
		t.Fatalf("the incidents are\n%q\nwant\n%q", got, want)
	}
	if len(told) != 2 {
		t.Errorf("whoever is on call heard of %q, want one message for each office", told)
	}

	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error { // three hours pass
		if _, err := sc.Q.Exec(ctx, `UPDATE incidents SET started_at = started_at - interval '3 hours', last_seen_at = last_seen_at - interval '3 hours'`); err != nil {
			return err
		}
		_, err := sc.Q.Exec(ctx, `UPDATE incident_signals SET occurred_at = occurred_at - interval '3 hours'`)
		return err
	})
	turn("office-a", false, hosts...)
	turn("office-a", true, hosts...)
	// The way back is a change, too, and part of the same turn.
	if got := incidents(); len(got) != 3 || got[0] != all || !strings.HasPrefix(got[1], "Several routes from office-a changed (8)") {
		t.Errorf("after the routes turned again: %q", got)
	}
	if len(told) != 3 {
		t.Errorf("whoever is on call heard of %q, want one message more", told)
	}
}

// TestARouteChangeAndTheSlownessItCausesAreOneIncident: traffic to a shop moves to a slower
// provider, and its checkout gets slow. A lab showed four incidents for that: the slow checkout,
// and one for each test that saw the new route, named after an internal number. They are one now,
// whichever sign comes first, under the shop's name. A tenant whose own shop has the same name
// keeps its own incident.
func TestARouteChangeAndTheSlownessItCausesAreOneIncident(t *testing.T) {
	for name, alertFirst := range map[string]bool{"the slow answer is seen first": true, "the new route is seen first": false} {
		t.Run(name, func(t *testing.T) { proveOneIncident(t, alertFirst) })
	}
}

func proveOneIncident(t *testing.T, alertFirst bool) {
	const page, front = "https://shop.example/checkout", "https://shop.example/"
	f := newPathChangeStorageFixture(t)
	ctx := t.Context()
	agent, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	var tests []string
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		if _, err := sc.Q.Exec(ctx, `INSERT INTO agents(tenant_id,id,name,hostname) VALUES($1,$2,'headquarters','hq')`, sc.Tenant.String(), agent); err != nil {
			return err
		}
		for _, target := range []string{page, front} {
			owned, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: target, Type: "http", Target: target,
				IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
			if err != nil {
				return err
			}
			tests = append(tests, owned.ID)
		}
		return nil
	})
	trace := func(test string, moved bool) { f.traceFrom(agent, test, "shop.example", moved) }
	sink := AlertSink(BuildCorrelator(f.pool, 10*time.Minute, f.server.log), f.server.log, nil)
	slow := func() {
		for _, tenant := range f.tenants {
			sink(tenancy.WithTenant(ctx, tenancy.ID(tenant)), alert.Alert{RuleID: "slow", RuleName: "Shop checkout is slow", TenantID: tenant,
				State: alert.StateFiring, Severity: alert.SeverityCritical, Metric: "probectl_probe_http_total_ms",
				Labels: map[string]string{"server_address": "shop.example", "server_port": "443"}, Value: 91, Threshold: 75, At: time.Now().UTC()})
		}
	}
	for _, test := range tests {
		trace(test, false)
	}
	if alertFirst {
		slow()
	}
	for range 2 {
		for _, test := range tests {
			trace(test, true)
		}
	}
	if !alertFirst {
		slow()
	}

	for lane, tenant := range f.tenants {
		type row struct {
			title, target string
			signals       int
		}
		var incidents []row
		var route *change.Event
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			rows, err := sc.Q.Query(ctx, `SELECT title,target,signal_count FROM incidents WHERE tenant_id=$1`, sc.Tenant.String())
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var r row
				if err := rows.Scan(&r.title, &r.target, &r.signals); err != nil {
					return err
				}
				incidents = append(incidents, r)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			events, err := (store.ChangeEvents{}).Between(ctx, sc, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 10)
			if len(events) > 0 {
				route = &events[0]
			}
			return err
		})
		want := 3 // the alert, and the new route as each of the two tests saw it
		if lane == 1 {
			want = 1 // the neighbor's own alert, and no word of a route that is not theirs
			if route != nil {
				t.Fatalf("the neighbor was told of a route change: %+v", route)
			}
		}
		if len(incidents) != 1 || incidents[0].signals != want || !strings.HasPrefix(incidents[0].target, "shop.example") {
			t.Fatalf("tenant %d has %+v, want one incident about the shop with %d signals", lane, incidents, want)
		}
		if lane == 0 && (route == nil || route.Title != "The route to shop.example changed" || route.Target != "shop.example" ||
			route.Summary != "Two traces in a row from headquarters went another way: hops 1 and 2 are different. There and back takes 44.6 ms now, and took 5.0 ms before.") {
			t.Fatalf("the route change says %+v", route)
		}
	}
}
