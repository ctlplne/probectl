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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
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
	sink := AlertSink(BuildCorrelator(f.pool, time.Minute, f.server.log), f.server.log, ProbeAlertDescriber(f.pool, nil))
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
		if own.Subject != name || own.MeasuredBy != agent || own.Sentence != name+" took 3.01 s, more than 2 s" {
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
	if about := f.server.AlertAbout(t.Context(), alert.Alert{TenantID: owner, RuleID: "incident-0d000000-0000-4000-8000-000000000001"}); about.Link != "https://probectl.example:8443/ui/incidents?incident=0d000000-0000-4000-8000-000000000001" {
		t.Errorf("an incident message links to %q", about.Link)
	}
}
