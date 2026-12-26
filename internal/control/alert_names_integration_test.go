// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/endpoint"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

// TestAnAlertNamesWhatItIsAbout: a firing alert names its test, its agent and its open incident, in
// the list and in the message that goes out, and a tenant never sees a name of its neighbor, not
// even when a series of its own carries the neighbor's test ID.
func TestAnAlertNamesWhatItIsAbout(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	f.server.cfg.OIDCRedirectURL = "https://probectl.example:8443/auth/callback"
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	owner, other := f.tenants[0], f.tenants[1]
	now := time.Now().UTC()

	tests, agents := map[string]string{}, map[string]string{}
	for i, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{permAlertRead, permIncidentRead} {
				if tenant == other && permission == permIncidentRead {
					continue // the neighbor's role may read alerts and no incidents
				}
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: []string{"Checkout", "Payroll"}[i], Type: "http",
				Target: "https://shop.example", IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
			if err != nil {
				return err
			}
			id := []string{"0a000000-0000-4000-8000-0000000000a1", "0a000000-0000-4000-8000-0000000000b1"}[i]
			name := []string{"branch-berlin", "branch-lagos"}[i]
			agent, err := (store.Agents{}).Register(ctx, sc, id, name, name, "v1", "spiffe://probectl/tenant/"+tenant+"/agent/"+id, []string{"http"})
			if err != nil {
				return err
			}
			tests[tenant], agents[tenant] = test.ID, agent.ID
			return nil
		})
	}

	slow := func(tenant, testID string) alert.Alert {
		return alert.Alert{TenantID: tenant, RuleID: "0c000000-0000-4000-8000-000000000001", RuleName: "Shop is slow", State: alert.StateFiring, Severity: alert.SeverityWarning,
			Metric: "probectl_probe_duration_seconds", Value: 3.01, Reason: "took 3.01 s, more than 2 s", At: now,
			Labels: map[string]string{"test_id": testID, "agent_id": agents[tenant], "server_address": "shop.example", "canary_type": "http"}}
	}
	sink := AlertSink(BuildCorrelator(f.pool, time.Minute, f.server.log), f.server.log, nil, ProbeAlertDescriber(f.pool, nil, nil, nil))
	for _, tenant := range f.tenants {
		a := slow(tenant, tests[tenant])
		sink(t.Context(), a)
		stray := slow(tenant, tests[map[string]string{owner: other, other: owner}[tenant]])
		stray.RuleID = "0c000000-0000-4000-8000-000000000002"
		var active []alert.ActiveAlert
		for i, each := range []alert.Alert{a, stray} {
			active = append(active, alert.ActiveAlert{Fingerprint: []string{"own", "stray"}[i], RuleID: each.RuleID, RuleName: each.RuleName, Severity: each.Severity,
				Metric: each.Metric, Labels: each.Labels, Value: each.Value, Reason: each.Reason, Since: now.Add(-time.Duration(i) * time.Minute), LastSeenAt: now})
		}
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			return (store.AlertActiveState{}).Replace(ctx, sc, active, now, now, 30*time.Second)
		})
	}

	f.server.alertingActive = true
	f.server.latestResults = NewLatestResults(0)
	for _, tenant := range f.tenants {
		f.server.latestResults.Record(tenant, ResultView{Type: "http", Target: "https://shop.example", AgentID: agents[tenant], ObservedAt: now,
			Error: `Get "https://shop.example": dial tcp: lookup shop.example on 127.0.0.11:53: no such host`, Attributes: map[string]string{otel.AttrTestID: tests[tenant]}})
	}
	for i, tenant := range f.tenants {
		var listed struct {
			Items []namedAlert `json:"items"`
		}
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], http.MethodGet, "/v1/alerts/active", nil, http.StatusOK)
		if err := json.Unmarshal(raw, &listed); err != nil || len(listed.Items) != 2 {
			t.Fatalf("%v: %s", err, raw)
		}
		own, stray := listed.Items[0], listed.Items[1]
		if own.Fingerprint != "own" {
			own, stray = stray, own
		}
		name, agent := []string{"Checkout", "Payroll"}[i], []string{"branch-berlin", "branch-lagos"}[i]
		if own.Subject != name || own.MeasuredBy != agent || own.Sentence != name+" took 3.01 s, more than 2 s: the name shop.example does not exist" ||
			!strings.HasPrefix(own.FirstCheck, "how the name is spelled") {
			t.Errorf("%s: %+v", name, own)
		}
		if stray.Subject != "" || stray.Sentence != "shop.example took 3.01 s, more than 2 s" || stray.IncidentID != "" {
			t.Errorf("%s: a series with a foreign test ID names %+v", name, stray)
		}
		// The incident is linked for a reader of incidents only, and it is the tenant's own.
		if may := tenant == owner; may != (own.IncidentID != "") {
			t.Errorf("%s: incident %q, may read incidents: %t", name, own.IncidentID, may)
		} else if may {
			f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
				held, err := (store.Incidents{}).Get(ctx, sc, own.IncidentID)
				if err == nil && (held.Title != "Checkout: Shop is slow" || held.Signals[0].Summary != "Checkout took 3.01 s, more than 2 s") {
					t.Errorf("the incident reads %q, %q", held.Title, held.Signals[0].Summary)
				}
				return err
			})
		}
		for _, foreign := range []string{"Checkout", "Payroll", "branch-berlin", "branch-lagos"} {
			if foreign != name && foreign != agent && strings.Contains(string(raw), foreign) {
				t.Errorf("%s reads %s: %s", name, foreign, raw)
			}
		}

		about := f.server.AlertAbout(t.Context(), slow(tenant, tests[tenant]))
		if about.Name != name || about.Agent != agent || about.Target != "https://shop.example" ||
			about.Link != "https://probectl.example:8443/ui/alerts?alert="+strings.ReplaceAll(slow(tenant, tests[tenant]).Reference(), ":", "%3A") {
			t.Errorf("the message of %s is about %+v", name, about)
		}
		if foreign := f.server.AlertAbout(t.Context(), slow(tenant, tests[map[string]string{owner: other, other: owner}[tenant]])); foreign.Name != "" || foreign.Target != "" {
			t.Errorf("a message of %s names a foreign test: %+v", name, foreign)
		}
	}

	// A device goes by the name that it gave itself, in its own tenant.
	graph := topology.NewMemoryStore()
	f.server.topo = graph
	for i, tenant := range f.tenants {
		devices, err := graph.ForTenant(tenant)
		if err != nil {
			t.Fatal(err)
		}
		devices.ObserveDevice(topology.DeviceInput{Address: "192.0.2.1", Name: []string{"edge-berlin", "edge-lagos"}[i]}, now)
	}
	down := func(tenant string) alert.Alert {
		return alert.Alert{TenantID: tenant, RuleID: "r-device", RuleName: "Device unreachable", State: alert.StateFiring, Metric: alert.DeviceReachableMetric,
			Reason: "does not answer", Labels: map[string]string{"device": "192.0.2.1", "agent_id": agents[tenant]}}
	}
	describe := ProbeAlertDescriber(f.pool, nil, graph, nil)
	for i, tenant := range f.tenants {
		name := []string{"edge-berlin", "edge-lagos"}[i]
		title, summary := describe(t.Context(), down(tenant))
		if title != "Device unreachable on "+name || summary != name+" does not answer" || f.server.AlertAbout(t.Context(), down(tenant)).Name != name {
			t.Errorf("a device of tenant %d: %q, %q", i, title, summary)
		}
	}

	if about := f.server.AlertAbout(t.Context(), alert.Alert{TenantID: owner, RuleID: "incident-0d000000-0000-4000-8000-000000000001"}); about.Link != "https://probectl.example:8443/ui/incidents?incident=0d000000-0000-4000-8000-000000000001" {
		t.Errorf("an incident message links to %q", about.Link)
	}
}

// TestAnAlertEndsWithItsTest: the alert of a deleted or switched-off test, or of a removed agent,
// ends, and one whose series is only silent for a while does not. Both are decided inside the
// tenant: a test of the neighbor is no test at all.
func TestAnAlertEndsWithItsTest(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	type subject struct{ kept, off, agent string }
	made := map[string]subject{}
	for i, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			var made1 subject
			for _, enabled := range []bool{true, false} {
				test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: fmt.Sprintf("enabled %t", enabled), Type: "http", Target: "https://shop.example",
					IntervalSeconds: 3600, TimeoutSeconds: 3, Enabled: enabled})
				if err != nil {
					return err
				}
				if enabled {
					made1.kept = test.ID
				} else {
					made1.off = test.ID
				}
			}
			id := []string{"0b000000-0000-4000-8000-0000000000a1", "0b000000-0000-4000-8000-0000000000b1"}[i]
			_, err := (store.Agents{}).Register(ctx, sc, id, "a", "a", "v1", "spiffe://probectl/tenant/"+tenant+"/agent/"+id, []string{"http"})
			made1.agent = id
			made[tenant] = made1
			return err
		})
	}
	const deleted, off, removed = "is no longer measured: the test was deleted", "is no longer measured: the test is switched off", "is no longer measured: its agent was removed"
	for i, tenant := range f.tenants {
		own, foreign := made[tenant], made[f.tenants[1-i]]
		gone := alertSubjectGone(f.pool, tenancy.ID(tenant), f.server.log)
		for _, tc := range []struct {
			test, agent string
			silent      time.Duration
			want        string
		}{
			{own.kept, own.agent, 3 * time.Hour, ""}, // an hourly test
			{own.kept, own.agent, 24 * time.Hour, "is no longer measured: nothing came for a day"},
			{own.off, own.agent, time.Minute, off},
			{"0b000000-0000-4000-8000-00000000dead", own.agent, time.Minute, deleted},
			{foreign.kept, own.agent, time.Minute, deleted},
			{"", "0b000000-0000-4000-8000-00000000dead", time.Minute, removed},
			{own.kept, foreign.agent, time.Minute, removed},
			{"", "", time.Hour, ""},
		} {
			labels := map[string]string{"test_id": tc.test, "agent_id": tc.agent}
			if got := gone(t.Context(), alert.ProbeSuccessMetric, labels, tc.silent); got != tc.want {
				t.Errorf("tenant %d, %v silent for %s: %q, want %q", i, labels, tc.silent, got, tc.want)
			}
		}
	}
}

// writtenSeries keeps what a writer of metrics is given.
type writtenSeries struct{ series []tsdb.Series }

func (w *writtenSeries) Write(_ context.Context, series []tsdb.Series) error {
	w.series = append(w.series, series...)
	return nil
}
func (*writtenSeries) Close() error { return nil }

// What a deleted test measured last says nothing about now: no quality is written about it, and the newest results do not
// list it. One of the neighbor is no test at all (DPR-1426, DPR-1427).
func TestADeletedTestLeavesTheNewestResults(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	results := NewLatestResults(0)
	f.server.latestResults = results
	now := time.Now()
	kept, foreign := map[string]string{}, map[string]string{}
	for i, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, name := range []string{"kept", "deleted"} {
				test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: name, Type: "icmp", Target: "192.0.2.7", IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
				if err != nil {
					return err
				}
				for _, owner := range []string{tenant, f.tenants[1-i]} { // the neighbor's id in this tenant's results
					for minute := 10; minute > 0; minute-- {
						results.Record(owner, ResultView{AgentID: "a", Type: "icmp", Target: "192.0.2.7", Success: true, ObservedAt: now.Add(-time.Duration(minute) * time.Minute),
							Metrics: map[string]float64{"loss.ratio": 0.2, "rtt.avg.ms": 20, "packets.sent": 5}, Attributes: map[string]string{otel.AttrTestID: test.ID, otel.AttrTestInterval: "60"}})
					}
				}
				if name == "kept" {
					kept[tenant], foreign[f.tenants[1-i]] = test.ID, test.ID
				} else if err := (store.Tests{}).Delete(ctx, sc, test.ID); err != nil {
					return err
				}
			}
			return nil
		})
	}
	written := &writtenSeries{}
	writeConnectionQuality(t.Context(), f.pool, results, written, slog.New(slog.DiscardHandler))
	about := map[string]map[string]bool{}
	for _, series := range written.series {
		tenant := series.Labels["tenant_id"]
		if about[tenant] == nil {
			about[tenant] = map[string]bool{}
		}
		about[tenant][series.Labels["test_id"]] = true
	}
	for _, tenant := range f.tenants {
		if got := about[tenant]; len(got) != 1 || !got[kept[tenant]] {
			t.Errorf("quality is written about the tests %v, want only %s", got, kept[tenant])
		}
		request := httptest.NewRequest(http.MethodGet, "/v1/results/latest", nil)
		answer := httptest.NewRecorder()
		principal := &auth.Principal{TenantID: tenant, UserID: "u", Permissions: map[string]bool{"test.read": true}}
		if err := f.server.handleLatestResults(answer, request.WithContext(tenancy.WithTenant(auth.WithPrincipal(request.Context(), principal), tenancy.ID(tenant)))); err != nil {
			t.Fatal(err)
		}
		if body := answer.Body.String(); strings.Count(body, `"agent_id"`) != 1 || !strings.Contains(body, kept[tenant]) || strings.Contains(body, foreign[tenant]) {
			t.Errorf("the newest results: %s, want only the one of %s", body, kept[tenant])
		}
	}
}

// laptopsSay is the store of the laptops: what the one that cannot open a site met.
type laptopsSay struct{ endpoint.ViewReader }

func (laptopsSay) SessionError(string, string, string) string {
	return "dial tcp 192.0.2.7:443: connect: connection refused"
}

// What a laptop met belongs to the page of the laptops. Somebody who may read alerts and no agents gets the alert
// without it.
func TestWhatALaptopMetNeedsTheRightToReadAgents(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	f.server.endpointViews = laptopsSay{f.server.endpointViews}
	active := []alert.ActiveAlert{{RuleName: "Test failing", Metric: alert.ProbeSuccessMetric, Reason: "0 < 1",
		Labels: map[string]string{"canary_type": "endpoint.session", "server_address": "https://login.example", "agent_id": "0b000000-0000-4000-8000-0000000000a1"}}}
	for permissions, told := range map[string]bool{"alert.read": false, "alert.read agent.read": true} {
		principal := &auth.Principal{TenantID: f.tenants[0], UserID: "u", Permissions: map[string]bool{}}
		for _, one := range strings.Fields(permissions) {
			principal.Permissions[one] = true
		}
		request := httptest.NewRequest(http.MethodGet, "/v1/alerts/active", nil)
		named, err := f.server.namedAlerts(request.WithContext(auth.WithPrincipal(request.Context(), principal)), active)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(named[0].Sentence, "nothing listens at 192.0.2.7:443"); got != told {
			t.Errorf("with %s: %q", permissions, named[0].Sentence)
		}
	}
}
