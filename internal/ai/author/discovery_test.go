// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package author

import (
	"fmt"
	"maps"
	"strings"
	"testing"
)

func targetTypes(ps []DiscoveryProposal) map[string]string {
	m := map[string]string{}
	for _, p := range ps {
		m[p.Spec.Target] = p.Spec.Type
	}
	return m
}

func TestDiscoverFromServiceMap(t *testing.T) {
	obs := []Observation{
		{Target: "payments.svc", Port: 443, Kind: "service", Count: 50},
		{Target: "db.svc", Port: 5432, Protocol: "tcp", Kind: "service", Count: 30},
		{Target: "ns.svc", Port: 53, Protocol: "udp", Kind: "service", Count: 20},
		{Target: "8.8.8.8", Kind: "flow", Count: 10},
		{Target: "noisy.svc", Port: 9999, Kind: "flow", Count: 1},      // below threshold → dropped
		{Target: "203.0.113.0/24", Kind: "prefix", Count: 40},          // a prefix → not a synthetic target
		{Target: "already.svc", Port: 443, Kind: "service", Count: 99}, // already monitored → deduped
	}
	existing := []string{"https://already.svc"}
	props := Discover(obs, existing, DiscoverOptions{})

	got := targetTypes(props)
	if got["https://payments.svc"] != "http" {
		t.Errorf("payments:443 → http https://payments.svc, got %v", got)
	}
	if got["db.svc:5432"] != "tcp" {
		t.Errorf("db:5432 → tcp, got %v", got)
	}
	if got["ns.svc"] != "dns" {
		t.Errorf("ns:53 → dns, got %v", got)
	}
	if got["8.8.8.8"] != "icmp" {
		t.Errorf("bare IP → icmp, got %v", got)
	}
	for tgt := range got {
		if strings.Contains(tgt, "noisy") {
			t.Error("a below-threshold observation must be dropped (noise)")
		}
		if strings.Contains(tgt, "already") {
			t.Error("an already-monitored target must be deduped")
		}
		if strings.Contains(tgt, "/24") {
			t.Error("a prefix must not become a synthetic-test proposal")
		}
	}

	// Ranked by score: payments (highest count + well-known-port bonus) is first.
	if len(props) == 0 || props[0].Spec.Target != "https://payments.svc" {
		t.Errorf("highest-score proposal should be payments, got %+v", props)
	}
}

func TestDiscoverThresholdAndCap(t *testing.T) {
	var obs []Observation
	for i := 0; i < 30; i++ {
		obs = append(obs, Observation{Target: fmt.Sprintf("svc-%02d.local", i), Port: 443, Kind: "service", Count: 5})
	}
	if props := Discover(obs, nil, DiscoverOptions{Max: 10}); len(props) != 10 {
		t.Errorf("cap not applied: got %d proposals, want 10", len(props))
	}
}

// FX-48 (F45): a registered domain the tenant's resolvers answered becomes a
// DNS test of that name, worded as a lookup, unless a test already covers the
// domain or one of its names.
func TestDiscoverResolverNamesProposeDNSTestsUnlessANameIsTested(t *testing.T) {
	obs := []Observation{
		{Target: "redbank.example", Port: 53, Protocol: "udp", Kind: "dns", Count: 120},
		{Target: "payments-red.example", Port: 53, Protocol: "udp", Kind: "dns", Count: 40},
		{Target: "red-cdn.example", Port: 53, Protocol: "udp", Kind: "dns", Count: 90},
	}
	existing := []string{"https://status.red-cdn.example/health", "payments-red.example"}
	props := Discover(obs, existing, DiscoverOptions{MinCount: 1})
	if len(props) != 1 {
		t.Fatalf("proposals = %+v, want only redbank.example", props)
	}
	p := props[0]
	if p.Spec.Type != "dns" || p.Spec.Target != "redbank.example" || p.Spec.Name != "redbank.example (DNS)" || p.Source != "dns" || p.Score != 122 {
		t.Fatalf("proposal = %+v", p)
	}
	if want := "Looked up 120× through your resolvers with no test covering it; suggest dns."; p.Rationale != want {
		t.Fatalf("rationale = %q, want %q", p.Rationale, want)
	}
	// A test of a sibling name that only shares a suffix string is not cover.
	props = Discover(obs[:1], []string{"https://notredbank.example"}, DiscoverOptions{MinCount: 1})
	if len(props) != 1 || props[0].Spec.Target != "redbank.example" {
		t.Fatalf("a different domain's test covered redbank.example: %+v", props)
	}
}

// When more proposals pass than the cap keeps, each source gives its best in
// turn, so thousands of lookups cannot crowd out a single incident; the kept
// list stays in score order.
func TestDiscoverSharesTheCapAcrossSources(t *testing.T) {
	var obs []Observation
	for i := range 25 {
		obs = append(obs, Observation{Target: fmt.Sprintf("busy%02d.example", i), Port: 53, Kind: "dns", Count: 5000 - i})
	}
	obs = append(obs,
		Observation{Target: "shop.example.com", Kind: "incident", Count: 1},
		Observation{Target: "checkout.example.com", Kind: "incident", Count: 2},
		Observation{Target: "198.51.100.7", Kind: "flow", Count: 9},
	)
	props := Discover(obs, nil, DiscoverOptions{MinCount: 1, Max: 20})
	if len(props) != 20 {
		t.Fatalf("kept %d proposals, want 20", len(props))
	}
	bySource := map[string]int{}
	for i, p := range props {
		bySource[p.Source]++
		if i > 0 && props[i-1].Score < p.Score {
			t.Fatalf("kept proposals are not in score order at %d: %+v", i, props)
		}
	}
	if bySource["incident"] != 2 || bySource["flow"] != 1 || bySource["dns"] != 17 {
		t.Fatalf("kept per source = %v, want every incident and flow plus 17 names", bySource)
	}
	if props[0].Spec.Target != "busy00.example" || props[len(props)-1].Spec.Target != "https://shop.example.com" {
		t.Fatalf("order = first %s, last %s", props[0].Spec.Target, props[len(props)-1].Spec.Target)
	}
	// Under the cap nothing is shared out: every proposal is kept.
	if all := Discover(obs, nil, DiscoverOptions{MinCount: 1, Max: 50}); len(all) != 28 {
		t.Fatalf("under the cap kept %d, want 28", len(all))
	}
}

// An incident is also raised about a pair of hosts, a policy or a service
// level. Discovery offered each as a website to test; accepted, the test failed
// every run and paged someone (DPR-1099).
func TestDiscoverIgnoresIncidentsThatNameNoAddress(t *testing.T) {
	var obs []Observation
	for _, target := range []string{
		"10.0.1.5→10.0.3.3", "10.0.1.5→c2.example.net", "device-policy:edge/leaf-1",
		"site:east->site:west", "checkout", "AS64500",
		"203.0.113.7", "api.example.com", "db.example.com:5432", "https://shop.example/cart",
	} {
		obs = append(obs, Observation{Target: target, Kind: "incident", Count: 3})
	}
	got := targetTypes(Discover(obs, nil, DiscoverOptions{MinCount: 1}))
	want := map[string]string{
		"203.0.113.7": "icmp", "https://api.example.com": "http",
		"db.example.com:5432": "tcp", "https://shop.example/cart": "http",
	}
	if !maps.Equal(got, want) {
		t.Errorf("proposals = %v, want only the incidents that name an address: %v", got, want)
	}
	// A one-word name from the service map is a real workload, not a label.
	if got := targetTypes(Discover([]Observation{{Target: "payments", Port: 443, Kind: "service", Count: 9}}, nil, DiscoverOptions{})); got["https://payments"] != "http" {
		t.Errorf("service-map name = %v, want https://payments still proposed", got)
	}
}
