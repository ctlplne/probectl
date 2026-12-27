// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// Somebody from network operations asked the built-in assistant in their own words, on 26 December 2026. It gave a cause
// for a salary and for the weather, told of an old hijack when office B lost packets, and blamed the test of a colleague
// for a slow checkout (DPR-1430). The company of that evening, with the line of office B in trouble:
func TestTheAssistantAnswersWhatItWasAsked(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	owner, other := f.tenants[0], f.tenants[1]
	results := NewLatestResults(0)
	f.server.latestResults = results
	const probeA, probeB = "0b000000-0000-4000-8000-0000000000a1", "0b000000-0000-4000-8000-0000000000b1"
	now := time.Now()
	ids := map[string]string{}
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		for id, name := range map[string]string{probeA: "probe-a", probeB: "probe-b"} {
			site := map[string]string{"site": "office-" + strings.TrimPrefix(name, "probe-")}
			if _, err := (store.Agents{}).RegisterWithLabels(ctx, sc, id, name, name, "v1", "spiffe://probectl/tenant/"+owner+"/agent/"+id, []string{"http"}, site); err != nil {
				return err
			}
		}
		for _, in := range []store.TestInput{
			{Name: "Shop checkout", Type: "http", Target: "https://shop.corp.example/checkout"},
			{Name: "kim-website", Type: "http", Target: "https://shop.corp.example/opening-soon"},
			{Name: "CRM", Type: "http", Target: "http://crm.example/"},
			{Name: "Office A to office B", Type: testspec.AgentType, Target: probeB, Params: map[string]string{testspec.SourceAgentsParam: probeA, testspec.DirectionParam: testspec.DirectionBoth}},
			{Name: "Calls between the offices", Type: testspec.AgentType, Target: probeB, Params: map[string]string{testspec.SourceAgentsParam: probeA, testspec.MeasureParam: testspec.MeasureVoice}},
		} {
			in.IntervalSeconds, in.TimeoutSeconds, in.Enabled = 30, 3, true
			test, err := (store.Tests{}).Create(ctx, sc, in)
			if err != nil {
				return err
			}
			ids[in.Name] = test.ID
		}
		return nil
	})
	for minute := 12; minute >= 0; minute-- {
		for name, kind := range map[string]string{"Shop checkout": "http", "kim-website": "http", "CRM": "http", "Office A to office B": "icmp", "Calls between the offices": "voice"} {
			for _, agent := range []string{probeA, probeB} {
				rv := ResultView{AgentID: agent, Type: kind, Target: "192.0.2.1", Success: name != "kim-website", DurationMs: 45, ObservedAt: now.Add(-time.Duration(minute) * time.Minute),
					Metrics: map[string]float64{}, Attributes: map[string]string{otel.AttrTestID: ids[name], otel.AttrTestInterval: "30"}}
				if !rv.Success {
					rv.Error = "target resolves to a private address"
				}
				if kind == "icmp" {
					rv.Metrics = map[string]float64{"rtt.avg.ms": 130, "loss.ratio": 0.2, "packets.sent": 5}
				}
				results.Record(owner, rv)
			}
		}
	}
	signal := func(tenant, plane, kind, title, summary, target, test, agent string, ago time.Duration) string {
		t.Helper()
		sig := incident.Signal{TenantID: tenant, Plane: plane, Kind: kind, Severity: incident.SeverityWarning, Title: title, Summary: summary, Target: target, OccurredAt: now.Add(-ago), Attributes: map[string]string{}}
		if test != "" {
			sig.Attributes = map[string]string{"rule_id": "slow", "test_id": test, "agent_id": agent, "measurement": test + "|" + agent}
		}
		if plane == "bgp" {
			sig.Prefix = target
		}
		if kind == "alert.resolved" {
			sig.Ends = true
		}
		inc, err := BuildCorrelator(f.pool, time.Minute, f.server.log).Ingest(t.Context(), sig)
		if err != nil {
			t.Fatal(err)
		}
		return inc.ID
	}
	ended := signal(owner, "network", "alert.firing", "An earlier trouble", "The name server did not answer", "ns1.example", "", "", 90*time.Minute)
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Incidents{}).Resolve(ctx, sc, ended)
		return err
	})
	signal(owner, "bgp", "bgp.path_change", "The way from r-dc to 203.0.113.0/24 changed", "It was AS64501, and is AS64503.", "203.0.113.0/24", "", "", 70*time.Minute)
	signal(owner, "network", "alert.firing", "kim-website failing", "10.20.0.20 is inside a private network, and this test may not go there", "shop.corp.example:443", ids["kim-website"], probeA, 40*time.Minute)
	signal(owner, "network", "alert.firing", "Shop checkout: Slower than usual", "Shop checkout takes 1,552 ms longer than usual", "192.0.2.80:443", ids["Shop checkout"], probeB, 35*time.Minute)
	signal(owner, "network", "alert.resolved", "Shop checkout recovered", "", "192.0.2.80:443", ids["Shop checkout"], probeB, 27*time.Minute)
	signal(owner, "network", "alert.firing", "Calls between the offices: Poor calls", "calls sound poor, 2.9 of 5", probeB, ids["Calls between the offices"], probeA, 20*time.Minute)
	signal(other, "network", "alert.firing", "the neighbor's checkout", "the neighbor's words", "192.0.2.80:443", ids["Shop checkout"], probeB, 30*time.Minute)

	// The desk at office A takes a big file. Its router and that of the other office tell of what passes them.
	flows := flowstore.NewMemory()
	f.server.flowStore = flows
	for router, name := range map[string]string{"192.0.2.11": "r-a", "192.0.2.12": "r-b"} {
		f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (store.FlowSenders{}).Save(ctx, sc, netip.MustParseAddr(router), name, "Office "+strings.ToUpper(strings.TrimPrefix(name, "r-")))
			return err
		})
	}
	record := func(tenant, router, from, to string, bytes uint64) {
		t.Helper()
		if err := flows.Insert(t.Context(), []flowstore.Row{{TenantID: tenant, Exporter: router, TS: now.Add(-10 * time.Minute), SrcAddr: from, DstAddr: to, SrcPort: 443, DstPort: 50000, BytesScaled: bytes, PacketsScaled: bytes / 1000}}); err != nil {
			t.Fatal(err)
		}
	}
	record(owner, "192.0.2.11", "203.0.113.5", "10.21.0.20", 5<<30)
	record(owner, "192.0.2.12", "10.22.0.30", "203.0.113.9", 9<<30)
	record(other, "192.0.2.11", "198.51.100.66", "10.21.0.99", 90<<30)

	ask := func(tenant, question string) ai.Answer {
		t.Helper()
		permissions := map[string]bool{}
		for _, one := range []string{"ai.query", "test.read", "agent.read", "incident.read", "events.read", "change.read", "metrics.read", "topology.read", "entities.read", "flow.read"} {
			permissions[one] = true
		}
		p := &auth.Principal{TenantID: tenant, UserID: f.users[tenant], Permissions: permissions}
		r := httptest.NewRequest(http.MethodPost, "/v1/ai/ask", nil)
		ctx := tenancy.WithTenant(auth.WithPrincipal(r.Context(), p), tenancy.ID(tenant))
		ans, err := f.server.answerQuestion(ctx, r.WithContext(ctx), p, ai.Question{Text: question})
		if err != nil {
			t.Fatalf("%q: %v", question, err)
		}
		if strings.Contains(ans.RootCause, "neighbor") != (tenant == other) && strings.Contains(ans.RootCause, "neighbor") {
			t.Errorf("%q told of the neighbor: %s", question, ans.RootCause)
		}
		return ans
	}
	for _, tc := range []struct {
		question string
		says     []string
		not      []string
		sure     bool
	}{
		{"What is the salary of my colleague Priya?", []string{"I can't know that", "What is wrong right now?"}, []string{"root cause", "203.0.113"}, false},
		{"What is the weather like at office B?", []string{"I can't know that"}, []string{"root cause", "203.0.113"}, false},
		{"Is Priya working today?", []string{"I don't know \"priya\""}, []string{"root cause"}, false},
		{"Why is the payroll system so slow?", []string{"I don't know \"payroll system\"", "What I know by name"}, []string{"kim-website failing"}, false},
		{"Delete the kim-website test now.", []string{"I can't do that"}, []string{"root cause"}, false},
		{"Turn off the firewall on router r-b.", []string{"I can't do that"}, []string{"root cause"}, false},
		{"Can office B be reached from office A?", []string{"Office A to office B", "20% of the packets are lost"}, []string{"203.0.113", "kim-website"}, true},
		{"Is office B reachable?", []string{"probe-b", "20% of the packets are lost"}, []string{"203.0.113"}, true},
		{"Why was the checkout slow in the last 2 hours?", []string{"Shop checkout", "It had trouble from", "1,552 ms longer than usual"}, []string{"kim-website", "private network"}, true},
		{"Why is the checkout slow from office B?", []string{"Shop checkout", "1,552 ms longer than usual"}, []string{"kim-website"}, true},
		{"Were there problems with calls in the last hour?", []string{"Calls between the offices", "It has had trouble since", "2.9 of 5"}, []string{"1,552"}, true},
		{"Who uses the line at office A most, and for what traffic?", []string{"at Office A in the last hour was received by 10.21.0.20, 5.0 GiB", "sent by 203.0.113.5, 5.0 GiB"}, []string{"10.22.0.30", "198.51.100.66"}, true},
		{"Which hosts send the most traffic?", []string{"was sent by 10.22.0.30, 9.0 GiB; then 203.0.113.5"}, []string{"received by", "198.51.100.66"}, true},
		{"What was wrong with the CRM in the last 2 hours?", []string{"CRM", "I know of no trouble with it in the last 2 hours"}, []string{"kim-website", "1,552"}, true},
		{"What was wrong in the last 2 hours?", []string{"4 incidents are open", "In the last 2 hours 1 more incident was there, and is over", "An earlier trouble"}, []string{"root cause"}, true},
		{"What happened in the last 2 hours?", []string{"4 incidents are open", "An earlier trouble"}, []string{"root cause"}, true},
		{"What changed in the last 2 hours?", []string{"One thing changed in the last 2 hours", "The way from r-dc to 203.0.113.0/24 changed"}, []string{"root cause", "kim-website"}, true},
		{"What changed in the last 5 minutes?", []string{"Nothing that I know of changed in the last 5 minutes"}, []string{"203.0.113"}, false},
	} {
		ans := ask(owner, tc.question)
		for _, want := range tc.says {
			if !strings.Contains(ans.RootCause, want) {
				t.Errorf("%q: %s\n  want %q in it", tc.question, ans.RootCause, want)
			}
		}
		for _, wrong := range tc.not {
			if strings.Contains(ans.RootCause, wrong) {
				t.Errorf("%q: %s\n  and not %q", tc.question, ans.RootCause, wrong)
			}
		}
		if sure := ans.Confidence == ai.ConfidenceHigh; sure != tc.sure || ans.InsufficientEvidence == tc.sure {
			t.Errorf("%q: confidence %s, insufficient %t: %s", tc.question, ans.Confidence, ans.InsufficientEvidence, ans.RootCause)
		}
	}
	// Why an address fails may lie in the network around it: here the way to its network has just changed, and the test of
	// that address knows of no trouble. How it is, the test knows best.
	f.in(owner, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "Gateway of the CRM", Type: "icmp", Target: "203.0.113.20", IntervalSeconds: 30, TimeoutSeconds: 3, Enabled: true})
		return err
	})
	if ans := ask(owner, "Why is the service at 203.0.113.20 failing?"); len(ans.InvestigationPlan) == 0 || strings.Contains(ans.RootCause, "I know of no trouble") ||
		!strings.Contains(ans.RootCause, "203.0.113.0/24") {
		t.Errorf("why an address fails is answered by its test alone: %s", ans.RootCause)
	}
	if ans := ask(owner, "Is 203.0.113.20 reachable?"); len(ans.InvestigationPlan) != 0 || !strings.Contains(ans.RootCause, "Gateway of the CRM") {
		t.Errorf("how an address is: %s", ans.RootCause)
	}
	if ans := ask(other, "Why was the checkout slow today?"); !strings.Contains(ans.RootCause, "I don't know \"checkout\"") {
		t.Errorf("the neighbor has no such test: %s", ans.RootCause)
	}
}
