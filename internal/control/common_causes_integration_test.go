// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/change"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The line of one office loses packets. A page, a login, pings, calls and a slower way were an
// incident each in the evaluation of v0.7.12, and none named the office. On the real database they
// are one now, with the office in its title; it ends when the alerts in it do; and a neighbor whose
// page has the same address keeps its own.
func TestOneBadLineIsOneIncidentThatNamesTheOffice(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	owner, neighbor := f.tenants[0], f.tenants[1]
	o := newOffices(func(test, agent string, round *ResultView) {
		switch {
		case test == "ping", test == "call":
			round.Metrics["rtt.avg.ms"], round.Metrics["loss.ratio"] = 119, 0.11
		case agent == probeB:
			fails(round, "dial tcp: lookup "+test+".example on 10.20.0.53:53: i/o timeout")
		}
	})
	ids := saveOffices(t, f, owner, o)

	finder := NewCauseFinder(f.pool, o.results(owner), f.server.log)
	finder.now = func() time.Time { return o.now }
	sink := AlertSink(BuildCorrelator(f.pool, 10*time.Minute, f.server.log), f.server.log, finder)
	raise := func(tenant, test, agent, rule string, state alert.State, at time.Time) {
		t.Helper()
		sink(t.Context(), alert.Alert{TenantID: tenant, RuleID: rule, RuleName: rule, Metric: alert.ProbeSuccessMetric, State: state, Severity: alert.SeverityCritical, At: at,
			Labels: map[string]string{"server_address": test + ".example", "test_id": ids[test], "agent_id": agent}})
	}
	open := func(tenant string) []incident.Incident {
		t.Helper()
		var found []incident.Incident
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) (err error) {
			found, err = (store.Incidents{}).OpenIncidents(ctx, sc)
			return err
		})
		return found
	}

	raise(neighbor, "shop", probeB, "Test failing", alert.StateFiring, o.now)
	for i, test := range []string{"shop", "login", "crm", "ping"} {
		raise(owner, test, probeB, "Test failing", alert.StateFiring, o.now.Add(time.Duration(i)*time.Second))
	}
	raise(owner, "call", probeA, "Poor calls", alert.StateFiring, o.now.Add(5*time.Second))
	slower := pathChangeSignal(&store.Test{ID: ids["ping"], TenantID: owner}, change.Event{Target: "10.21.0.10", Title: "The way from probe-b to probe-a takes 86 ms longer",
		OccurredAt: o.now.Add(6 * time.Second), Attributes: map[string]string{"vantage": path.AgentVantage(probeB)}})
	finder.Explain(t.Context(), &slower)
	if _, err := BuildCorrelator(f.pool, 10*time.Minute, f.server.log).Ingest(t.Context(), slower); err != nil {
		t.Fatal(err)
	}

	mine := open(owner)
	if len(mine) != 1 || mine[0].Title != "Connection trouble at probe-b" || mine[0].SignalCount != 6 || mine[0].Cause == nil ||
		mine[0].Cause.Kind != incident.CausePlace || !slices.Equal(mine[0].Cause.Of, []string{probeB}) || !strings.Contains(mine[0].Cause.Summary, "11% of the packets are lost") {
		t.Fatalf("office B's line is %+v", mine)
	}
	if theirs := open(neighbor); len(theirs) != 1 || theirs[0].Cause != nil || strings.Contains(theirs[0].Title, "probe-b") {
		t.Fatalf("the neighbor has %+v", theirs)
	}

	// Hours later the shop fails for office A too. That is another matter, and gets an incident of its own.
	raise(owner, "shop", probeA, "Test failing", alert.StateFiring, o.now.Add(5*time.Hour))
	if mine = open(owner); len(mine) != 2 {
		t.Fatalf("a page that fails elsewhere was put into %+v", mine)
	}

	// Office B recovers: its incident ends by itself, although a changed way is in it, which has no end.
	done := o.now.Add(6 * time.Hour)
	for _, test := range []string{"shop", "login", "crm", "ping"} {
		raise(owner, test, probeB, "Test failing", alert.StateResolved, done)
	}
	raise(owner, "call", probeA, "Poor calls", alert.StateResolved, done)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		later := done.Add(11 * time.Minute)
		if _, err := (store.Incidents{}).EndOver(ctx, sc, store.IncidentEndings{Settled: later.Add(-10 * time.Minute), Quiet: later.Add(-24 * time.Hour), AlertsKnown: true,
			Firing: []store.FiringAlert{{RuleID: "Test failing", Target: "shop.example", Agent: probeA}}}); err != nil {
			return err
		}
		return nil
	})
	if mine = open(owner); len(mine) != 1 || mine[0].Cause != nil {
		t.Errorf("after office B recovered these are open: %+v", mine)
	}
}

// saveOffices puts the agents and tests of the company into the tenant, and gives its results their ids.
func saveOffices(t *testing.T, f *roleExplanationAPIFixture, tenant string, o *offices) map[string]string {
	t.Helper()
	ids := map[string]string{}
	f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
		for _, a := range o.agents {
			if _, err := sc.Q.Exec(ctx, `INSERT INTO agents(tenant_id,id,name,hostname,status,last_seen_at) VALUES($1,$2,$3,$3,'online',now())`, sc.Tenant.String(), a.ID, a.Name); err != nil {
				return err
			}
		}
		for _, test := range o.tests {
			owned, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: test.Name, Type: test.Type, Target: test.Target, Params: test.Params, IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
			if err != nil {
				return err
			}
			ids[test.ID] = owned.ID
		}
		return nil
	})
	for _, round := range o.rounds {
		round.Attributes["probectl.test.id"] = ids[round.Attributes["probectl.test.id"]]
	}
	return ids
}
