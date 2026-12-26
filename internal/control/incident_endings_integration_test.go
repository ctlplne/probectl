// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// An incident ends by itself once everything in it is over, and not a minute earlier: not
// while an alert still fires, not while it may flap, not right after a restart, and not
// after a person opened it again.
func TestAnIncidentEndsWhenEverythingInItIsOver(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	now := time.Now()
	correlator := BuildCorrelator(f.pool, 10*time.Minute, f.server.log)
	sink := AlertSink(correlator, f.server.log, nil)
	alertAbout := func(tenant, host string) alert.Alert {
		return alert.Alert{TenantID: tenant, RuleID: "rule-down", RuleName: "Test failing", Metric: alert.ProbeSuccessMetric,
			Severity: alert.SeverityCritical, Labels: map[string]string{"server_address": host}}
	}
	send := func(tenant, host string, state alert.State, ago time.Duration) {
		t.Helper()
		a := alertAbout(tenant, host)
		a.State, a.At = state, time.Now().Add(-ago)
		sink(t.Context(), a)
	}
	detect := func(tenant, target string, ago time.Duration) {
		t.Helper()
		if _, err := correlator.Ingest(t.Context(), incident.Signal{TenantID: tenant, Plane: "threat", Kind: "ndr.beaconing", Severity: incident.SeverityWarning,
			Title: "Periodic beaconing", Target: target, OccurredAt: time.Now().Add(-ago)}); err != nil {
			t.Fatal(err)
		}
	}
	// evaluator publishes what fires, as the leader does after every pass.
	evaluator := func(tenant string, since time.Duration, hosts ...string) {
		t.Helper()
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			var active []alert.ActiveAlert
			for _, host := range hosts {
				a := alertAbout(tenant, host)
				active = append(active, alert.ActiveAlert{Fingerprint: "fp-" + host, RuleID: a.RuleID, RuleName: a.RuleName, Severity: a.Severity,
					Metric: a.Metric, Labels: a.Labels, Since: now.Add(-time.Hour), LastSeenAt: now})
			}
			return (store.AlertActiveState{}).Replace(ctx, sc, active, now, now.Add(-since), 30*time.Second)
		})
	}
	read := func(tenant string) map[string]incident.Incident {
		t.Helper()
		byTarget := map[string]incident.Incident{}
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			all, _, err := (store.Incidents{}).List(ctx, sc, 100)
			if err == nil {
				err = inTime(ctx, sc, pointersTo(all)...)
			}
			for _, inc := range all {
				byTarget[inc.Target] = inc
			}
			return err
		})
		return byTarget
	}
	var told []string
	ender := NewIncidentEnder(f.pool, 10*time.Minute, 24*time.Hour, func(_ context.Context, inc incident.Incident) {
		if inc.TenantID == owner || inc.TenantID == other { // it looks after every tenant, also those of other tests
			told = append(told, inc.Target)
		}
	}, f.server.log)
	ender.now = func() time.Time { return now }
	look := func() {
		t.Helper()
		if err := ender.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	const (
		recovered  = "192.0.2.1"
		failing    = "192.0.2.2"
		justNow    = "192.0.2.3"
		mixed      = "192.0.2.4"
		forgotten  = "192.0.2.5"
		reopened   = "192.0.2.6"
		oldFinding = "10.0.0.5→203.0.113.1:443"
		newFinding = "10.0.0.5→203.0.113.2:443"
	)
	send(owner, recovered, alert.StateFiring, 3*time.Hour)
	send(owner, recovered, alert.StateResolved, time.Hour)
	send(owner, failing, alert.StateFiring, 72*time.Hour)
	send(owner, justNow, alert.StateFiring, 3*time.Hour)
	send(owner, justNow, alert.StateResolved, 5*time.Minute)
	send(owner, mixed, alert.StateFiring, 3*time.Hour)
	detect(owner, mixed, 3*time.Hour)
	send(owner, mixed, alert.StateResolved, 2*time.Hour)
	send(owner, forgotten, alert.StateFiring, 26*time.Hour) // its rule was deleted: nobody reported the end
	send(owner, reopened, alert.StateFiring, 5*time.Hour)
	send(owner, reopened, alert.StateResolved, 4*time.Hour)
	detect(owner, oldFinding, 25*time.Hour)
	detect(owner, newFinding, 23*time.Hour)
	// The other tenant has the same rule about the same address, and it still fails.
	send(other, recovered, alert.StateFiring, 3*time.Hour)
	evaluator(other, time.Hour, recovered)

	// The control plane started a minute ago. No alert fires yet, which says nothing.
	evaluator(owner, time.Minute)
	look()
	for target, inc := range read(owner) {
		if ended := inc.Status == incident.StatusResolved; ended != (target == oldFinding) {
			t.Errorf("right after a restart the incident about %s is %s", target, inc.Status)
		}
		// All of them wait, and those in which every alert ended say since when (DPR-1348).
		over, since := map[string]time.Duration{recovered: time.Hour, justNow: 5 * time.Minute, reopened: 4 * time.Hour}[target]
		if since != (inc.RecoveredAt != nil) || since && inc.RecoveredAt.Sub(now.Add(-over)).Abs() > time.Minute {
			t.Errorf("the incident about %s is over since %v, want %v ago (%t)", target, inc.RecoveredAt, over, since)
		}
	}

	evaluator(owner, time.Hour, failing)
	look()
	got := read(owner)
	for target, want := range map[string]incident.Resolution{recovered: incident.ResolvedAlertsOver, reopened: incident.ResolvedAlertsOver,
		forgotten: incident.ResolvedQuiet, oldFinding: incident.ResolvedQuiet, failing: "", justNow: "", mixed: "", newFinding: ""} {
		inc := got[target]
		if inc.Resolution != want || (inc.Status == incident.StatusResolved) != (want != "") {
			t.Errorf("the incident about %s is %s by %q, want %q", target, inc.Status, inc.Resolution, want)
		}
	}
	if inc := got[recovered]; inc.RecoveredAt != nil || inc.SignalCount != 2 || inc.ResolvedAt == nil || !inc.ResolvedAt.Equal(inc.LastSeenAt) {
		t.Errorf("the recovered incident is %+v, want it to end when the alert did", inc)
	}
	if len(told) != 4 {
		t.Errorf("told about %v, want the four that ended", told)
	}
	if inc := read(other)[recovered]; inc.Status != incident.StatusOpen || inc.RecoveredAt != nil {
		t.Errorf("one tenant's quiet ended another tenant's incident: %+v", inc)
	}

	// A person opens one again: it stays open until something new happens in it.
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Incidents{}).Reopen(ctx, sc, got[reopened].ID)
		if err != nil {
			return err
		}
		var recorded int
		if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'incident.resolve' AND actor = 'system'`,
			sc.Tenant.String()).Scan(&recorded); err != nil {
			return err
		}
		if recorded != 4 {
			t.Errorf("%d endings in the audit stream, want 4", recorded)
		}
		return nil
	})
	look()
	if inc := read(owner)[reopened]; inc.Status != incident.StatusOpen || inc.Resolution != "" {
		t.Errorf("a reopened incident was closed again: %+v", inc)
	}
	send(owner, reopened, alert.StateResolved, 0) // the test recovered again meanwhile
	now = now.Add(2 * time.Hour)
	evaluator(owner, time.Hour, failing)
	look()
	if inc := read(owner)[reopened]; inc.Status != incident.StatusResolved || inc.SignalCount != 3 {
		t.Errorf("after something new the reopened incident is %+v, want it to end", inc)
	}
}

// The same on the database: the failure of a page that nobody tested before is no part of an incident of its site
// that is over, and it is one of an incident that goes on.
func TestAnotherPageIsNoPartOfAnIncidentThatIsOver(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	tenant := f.tenants[0]
	sink := AlertSink(BuildCorrelator(f.pool, 10*time.Minute, f.server.log), f.server.log, nil)
	send := func(page string, state alert.State, ago time.Duration) {
		sink(t.Context(), alert.Alert{TenantID: tenant, RuleID: "rule-down", RuleName: "Test failing", Metric: alert.ProbeSuccessMetric, Severity: alert.SeverityCritical,
			State: state, At: time.Now().Add(-ago), Labels: map[string]string{"server_address": page, "agent_id": "11111111-1111-4111-8111-111111111111", "test_id": page}})
	}
	send("https://over.example/", alert.StateFiring, 8*time.Minute)
	send("https://over.example/", alert.StateResolved, 7*time.Minute)
	send("https://over.example/no-such-page", alert.StateFiring, 3*time.Minute)
	send("https://down.example/", alert.StateFiring, 8*time.Minute)
	send("https://down.example/login", alert.StateFiring, 3*time.Minute)

	signals := map[string]int{}
	f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
		all, _, err := (store.Incidents{}).List(ctx, sc, 100)
		for _, inc := range all {
			signals[inc.Target] = inc.SignalCount
		}
		return err
	})
	if signals["https://over.example/"] != 2 || signals["https://over.example/no-such-page"] != 1 || signals["https://down.example/"] != 2 || signals["https://down.example/login"] != 0 {
		t.Fatalf("signals of each incident: %v", signals)
	}
}

// The incident of a goal that was missed stayed open for a day after everything worked again, because nobody told its end.
func TestTheIncidentOfAMissedGoalEndsWithIt(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	tenant := f.tenants[0]
	correlator := BuildCorrelator(f.pool, 10*time.Minute, f.server.log)
	now := time.Now()
	tell := func(kind, window string, ago time.Duration) {
		t.Helper()
		sig := incident.Signal{TenantID: tenant, Plane: "slo", Kind: kind, Severity: incident.SeverityCritical, Title: "checkout", Target: "checkout-goal", OccurredAt: now.Add(-ago),
			Attributes: map[string]string{incident.FindingAttribute: "slo:checkout:" + window}, Ends: kind == "slo.over"}
		if _, err := correlator.Ingest(t.Context(), sig); err != nil {
			t.Fatal(err)
		}
	}
	ender := NewIncidentEnder(f.pool, 10*time.Minute, 24*time.Hour, func(context.Context, incident.Incident) {}, f.server.log)
	ender.now = func() time.Time { return now }
	state := func() (inc incident.Incident) {
		t.Helper()
		if err := ender.look(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			all, _, err := (store.Incidents{}).List(ctx, sc, 100)
			if err == nil {
				err = inTime(ctx, sc, pointersTo(all)...)
			}
			for _, one := range all {
				if one.Target == "checkout-goal" {
					inc = one
				}
			}
			return err
		})
		return inc
	}
	f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.AlertActiveState{}).Replace(ctx, sc, nil, now, now.Add(-time.Hour), 30*time.Second)
	})
	tell("slo.burn_rate", "fast", 3*time.Hour)
	tell("slo.burn_rate", "medium", 3*time.Hour-time.Minute)
	tell("slo.over", "fast", 2*time.Hour)
	if inc := state(); inc.Status != incident.StatusOpen || inc.RecoveredAt != nil || inc.SignalCount != 3 {
		t.Fatalf("with one of two over = %+v, want one open incident with three signals", inc)
	}
	tell("slo.over", "medium", time.Hour)
	if inc := state(); inc.Status != incident.StatusResolved || inc.Resolution != incident.ResolvedAlertsOver || inc.SignalCount != 4 {
		t.Fatalf("with both over = %+v, want it to end by itself", inc)
	}
}
