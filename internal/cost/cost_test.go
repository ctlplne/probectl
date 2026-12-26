// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var costT = time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)

// fixtureEngine: two AZs in us-east-1 + one zone in eu-west-1; checkout
// (payments team) in 1a, inventory (logistics) in 1b, analytics in eu-west-1a.
func fixtureEngine(t *testing.T, prices *PriceTable, budgets []Budget, clock func() time.Time) *Engine {
	t.Helper()
	zones, err := ParseZoneRules("10.0.1.0/24=us-east-1a, 10.0.2.0/24=us-east-1b, 10.9.0.0/16=eu-west-1a")
	if err != nil {
		t.Fatal(err)
	}
	owners, err := ParseOwnerRules("10.0.1.0/24=checkout:payments, 10.0.2.0/24=inventory:logistics, 10.9.0.0/16=analytics:data")
	if err != nil {
		t.Fatal(err)
	}
	return NewEngine(NewMapper(zones, owners), prices, budgets, clock)
}

// The sprint's named test: fixture flows + pricing → expected dollars per
// service (and team showback).
func TestCostAttribution(t *testing.T) {
	e := fixtureEngine(t, DefaultPriceTable(), nil, time.Now)

	// checkout → inventory: 10 GiB inter-AZ @ $0.01/GiB = $0.10
	e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 10 << 30, At: costT})
	// checkout → analytics (eu): 5 GiB inter-region @ $0.02/GiB = $0.10
	e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.9.0.9", Bytes: 5 << 30, At: costT})
	// checkout → internet: 2 GiB @ $0.09/GiB = $0.18
	e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "203.0.113.50", Bytes: 2 << 30, At: costT})
	// inventory same-zone: free.
	e.Observe("t1", FlowSample{Src: "10.0.2.7", Dst: "10.0.2.8", Bytes: 100 << 30, At: costT})

	s := e.Summary("t1")
	if !s.Priced || !s.ZonesMapped {
		t.Fatalf("honesty flags: %+v", s)
	}
	wantCheckout := 0.10 + 0.10 + 0.18
	if got := s.ByService["checkout"].USD; math.Abs(got-wantCheckout) > 1e-9 {
		t.Fatalf("checkout USD = %.4f, want %.4f", got, wantCheckout)
	}
	if got := s.ByService["inventory"].USD; got != 0 {
		t.Fatalf("same-zone traffic priced: $%.4f", got)
	}
	// Team showback mirrors the service attribution.
	if got := s.ByTeam["payments"].USD; math.Abs(got-wantCheckout) > 1e-9 {
		t.Fatalf("payments team USD = %.4f, want %.4f", got, wantCheckout)
	}
	if s.ByClass[ClassInterAZ].Bytes != 10<<30 || s.ByClass[ClassInternet].USD == 0 {
		t.Fatalf("class breakdown = %+v", s.ByClass)
	}
	// Trend bucket carries the volume + dollars.
	if len(s.Trend) != 1 || s.Trend[0].Bytes == 0 || s.Trend[0].USD == 0 {
		t.Fatalf("trend = %+v", s.Trend)
	}

	// Tenant isolation: another tenant sees nothing.
	if other := e.Summary("t2"); other.TotalBytes != 0 || len(other.ByService) != 0 {
		t.Fatalf("cross-tenant cost data: %+v", other)
	}
}

// The sprint's named test: a cross-AZ "chatty service" is detected.
func TestChattyCrossAZDetection(t *testing.T) {
	e := fixtureEngine(t, DefaultPriceTable(), nil, time.Now)

	// 600 MiB ×2 inter-AZ from checkout: crosses the 1 GiB chatty threshold.
	for i := 0; i < 2; i++ {
		e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 600 << 20,
			At: costT.Add(time.Duration(i) * time.Minute)})
	}
	// A quiet inter-AZ pair stays under it.
	e.Observe("t1", FlowSample{Src: "10.0.2.7", Dst: "10.0.1.5", Bytes: 1 << 20, At: costT})

	s := e.Summary("t1")
	if len(s.ChattyPairs) < 2 {
		t.Fatalf("pairs = %+v", s.ChattyPairs)
	}
	top := s.ChattyPairs[0]
	if !top.Chatty || top.Service != "checkout" || top.SrcZone != "us-east-1a" || top.DstZone != "us-east-1b" {
		t.Fatalf("top pair = %+v", top)
	}
	for _, p := range s.ChattyPairs[1:] {
		if p.Chatty {
			t.Fatalf("quiet pair flagged chatty: %+v", p)
		}
	}
}

// The sprint's named test: no pricing → volume-only, honestly flagged.
func TestDegradationWithoutPricing(t *testing.T) {
	e := fixtureEngine(t, nil, nil, time.Now) // nil price table = volume-only

	e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 10 << 30, At: costT})
	s := e.Summary("t1")
	if s.Priced {
		t.Fatal("priced=true without a price table")
	}
	if s.TotalUSD != 0 {
		t.Fatalf("dollars invented without pricing: $%.2f", s.TotalUSD)
	}
	if s.TotalBytes != 10<<30 || s.ByService["checkout"].Bytes != 10<<30 {
		t.Fatalf("volume accounting must survive: %+v", s)
	}
	// Without zone rules everything is unknown-class volume — still counted.
	bare := NewEngine(NewMapper(nil, nil), nil, nil, time.Now)
	bare.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 1 << 20, At: costT})
	bs := bare.Summary("t1")
	if bs.UnpricedBytes != bs.TotalBytes || bs.ByTeam["(unattributed)"].UnpricedBytes != 1<<20 || bs.Trend[0].UnpricedBytes != 1<<20 {
		t.Errorf("traffic between unknown zones looks as if it cost nothing: %+v", bs)
	}
	if bs.ZonesMapped || bs.ByClass[ClassUnknown].Bytes != 1<<20 {
		t.Fatalf("bare summary = %+v", bs)
	}
}

// The sprint's "Done when": a budget trend/alert fires — once per month.
func TestBudgetAlertFiresOncePerMonth(t *testing.T) {
	budgets, err := ParseBudgets("team:payments=0.15, service:analytics=100")
	if err != nil {
		t.Fatal(err)
	}
	now := costT
	e := fixtureEngine(t, DefaultPriceTable(), budgets, func() time.Time { return now })

	// 10 GiB inter-AZ = $0.10: under budget, no signal.
	if sigs := e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 10 << 30, At: costT}); len(sigs) != 0 {
		t.Fatalf("premature alert: %+v", sigs)
	}
	// Another 10 GiB → $0.20 ≥ $0.15: the breach signal fires.
	sigs := e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 10 << 30, At: costT.Add(time.Hour)})
	if len(sigs) != 1 {
		t.Fatalf("want 1 budget signal, got %d", len(sigs))
	}
	sig := sigs[0]
	if sig.Plane != "cost" || sig.Kind != "cost.budget_exceeded" || sig.TenantID != "t1" ||
		sig.Attributes["cost.budget_name"] != "payments" {
		t.Fatalf("signal = %+v", sig)
	}
	if !strings.Contains(sig.Summary, "$0.20") || !strings.Contains(sig.Summary, "$0.15") {
		t.Fatalf("summary = %s", sig.Summary)
	}
	// Continued spend in the SAME month stays quiet (alert fatigue control)…
	if sigs := e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 10 << 30, At: costT.Add(2 * time.Hour)}); len(sigs) != 0 {
		t.Fatalf("re-alerted within the month: %+v", sigs)
	}
	// …and the budget status shows the breach.
	s := e.Summary("t1")
	var payments *BudgetStatus
	for i := range s.Budgets {
		if s.Budgets[i].Name == "payments" {
			payments = &s.Budgets[i]
		}
	}
	if payments == nil || !payments.Exceeded || payments.SpentUSD < 0.15 {
		t.Fatalf("budget status = %+v", s.Budgets)
	}
	// A NEW month resets the accumulator and may alert again.
	nextMonth := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	now = nextMonth
	if sigs := e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 30 << 30, At: nextMonth}); len(sigs) != 1 {
		t.Fatalf("new month did not re-arm the budget: %+v", sigs)
	}
}

func TestCostCoverageStartsOnObservation(t *testing.T) {
	now := costT
	engine := fixtureEngine(t, DefaultPriceTable(), nil, func() time.Time { return now })
	cold := engine.Summary("owner")
	body, err := json.Marshal(cold)
	if err != nil || !cold.DataSince.IsZero() || bytes.Contains(body, []byte("data_since")) || len(engine.tenants) != 0 {
		t.Fatalf("reading an empty tenant started its coverage: %s, %v", body, err)
	}

	now = now.Add(10 * time.Minute)
	firstObserved := now
	sample := FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 2 << 30, At: costT}
	engine.Observe("owner", sample)
	now = now.Add(time.Minute)
	engine.Observe("owner", sample)
	active := engine.Summary("owner")
	if !active.DataSince.Equal(firstObserved) || active.TotalBytes != 4<<30 {
		t.Fatalf("first observation did not establish durable-in-process coverage: %+v", active)
	}
	if sibling := engine.Summary("sibling"); !sibling.DataSince.IsZero() || sibling.TotalBytes != 0 {
		t.Fatalf("sibling inherited coverage: %+v", sibling)
	}
}

func TestBudgetUsesCurrentUTCMonthDespiteLateObservations(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 1, 0, 0, time.UTC)
	engine := fixtureEngine(t, DefaultPriceTable(), []Budget{{Kind: "team", Name: "payments", MonthlyUSD: 0.15}},
		func() time.Time { return now })
	observe := func(tenant string, bytes uint64, at time.Time) int {
		t.Helper()
		signals := engine.Observe(tenant, FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: bytes, At: at})
		for _, sig := range signals {
			if sig.TenantID != tenant || sig.Attributes["cost.month"] != now.Format("2006-01") {
				t.Fatalf("signal is bound to the wrong tenant or month: %+v", sig)
			}
		}
		return len(signals)
	}
	if n := observe("owner", 10<<30, now.In(time.FixedZone("UTC-07", -7*60*60))); n != 0 {
		t.Fatal("first current-month observation is below the threshold")
	}
	if n := observe("owner", 30<<30, now.Add(-2*time.Minute)); n != 0 {
		t.Fatal("late June traffic raised a July budget signal")
	}
	if n := observe("owner", 10<<30, now.AddDate(0, 1, 0)); n != 0 {
		t.Fatal("an August timestamp changed the active July budget")
	}
	partial := engine.Summary("owner")
	if partial.TotalBytes != 50<<30 || math.Abs(partial.Budgets[0].SpentUSD-0.10) > 1e-9 || partial.Budgets[0].Exceeded {
		t.Fatalf("late flow reset or contaminated the current budget: %+v", partial)
	}
	if n := observe("owner", 10<<30, now); n != 1 {
		t.Fatal("both July observations should cross the July threshold")
	}
	if n := observe("owner", 10<<30, now.Add(-2*time.Minute)); n != 0 {
		t.Fatal("late June traffic rearmed a budget")
	}
	if n := observe("owner", 30<<30, now); n != 0 {
		t.Fatal("July breach repeated after late telemetry")
	}
	if sibling := engine.Summary("sibling"); sibling.TotalBytes != 0 || sibling.Budgets[0].SpentUSD != 0 {
		t.Fatalf("the sibling's budget changed: %+v", sibling)
	}
	now = now.AddDate(0, 1, 0)
	rolled := engine.Summary("owner")
	if rolled.TotalBytes != 100<<30 || rolled.Budgets[0].SpentUSD != 0 || rolled.Budgets[0].Exceeded {
		t.Fatalf("the quiet August rollover retained July's budget state: %+v", rolled)
	}
	if n := observe("owner", 30<<30, now); n != 1 {
		t.Fatal("August's independent budget did not rearm")
	}
}

func TestParsersFailClosed(t *testing.T) {
	if _, err := ParseZoneRules("not-a-rule"); err == nil {
		t.Error("bad zone rule accepted")
	}
	if _, err := ParseZoneRules("10.0.0.0/8"); err == nil {
		t.Error("zone rule without zone accepted")
	}
	if _, err := ParseOwnerRules("10.0.0.0/8=:team"); err == nil {
		t.Error("owner rule without service accepted")
	}
	if _, err := ParseBudgets("payments=500"); err == nil {
		t.Error("budget without kind accepted")
	}
	if _, err := ParseBudgets("team:payments=-5"); err == nil {
		t.Error("negative budget accepted")
	}
	for _, value := range []string{"NaN", "+Inf"} {
		if _, err := ParseBudgets("team:payments=" + value); err == nil {
			t.Errorf("non-finite budget %q accepted", value)
		}
	}
	if _, err := ParseBudgets("team:payments=5,team:payments=10"); err == nil {
		t.Error("duplicate team budget accepted")
	}
	if _, err := LoadPriceTable("/does/not/exist.json"); err == nil {
		t.Error("missing price file accepted")
	}
	// Region derivation convention.
	if r := regionOfZone("us-east-1a"); r != "us-east-1" {
		t.Errorf("regionOfZone = %s", r)
	}
}

func TestLoadPriceTableBoundsFile(t *testing.T) {
	const maxBytes = 1 << 20

	raw := []byte(`{"per_gib":{"internet_egress":0.09},"source":"test","as_of":"2026-08-01","license":"test"}`)
	if len(raw) > maxBytes {
		t.Fatalf("price-table fixture is %d bytes, exceeds boundary", len(raw))
	}
	exact := append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), maxBytes-len(raw))...)

	for _, tc := range []struct {
		name    string
		body    []byte
		wantErr string
	}{
		{name: "exact limit", body: exact},
		{
			name:    "one byte over",
			body:    append(append([]byte(nil), exact...), ' '),
			wantErr: "price table exceeds 1048576-byte limit",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "prices.json")
			if err := os.WriteFile(path, tc.body, 0o600); err != nil {
				t.Fatal(err)
			}

			table, err := LoadPriceTable(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadPriceTable exact-limit file: %v", err)
				}
				if got := table.PerGiB[ClassInternet]; got != 0.09 {
					t.Fatalf("internet egress rate = %v, want 0.09", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadPriceTable oversized error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// Past the pair limit every further pair shares one row. That row must not wear
// the name of whichever pair came first, nor call their sum one chatty pair.
func TestOverflowingZonePairsShareAnUnnamedRow(t *testing.T) {
	var zones []string
	for i := range maxKeys + 3 {
		zones = append(zones, fmt.Sprintf("10.%d.%d.0/24=az-%d/eu", i/256, i%256, i))
	}
	rules, err := ParseZoneRules(strings.Join(zones, ","))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(NewMapper(rules, nil), nil, nil, time.Now)
	e.chatty = 100
	for i := range maxKeys + 2 {
		e.Observe("t1", FlowSample{Src: fmt.Sprintf("10.%d.%d.9", i/256, i%256), Dst: fmt.Sprintf("10.%d.%d.9", (i+1)/256, (i+1)%256),
			Bytes: 60, At: time.Now()})
	}
	pairs := e.tenants["t1"].pairs
	other := pairs["(other)"]
	if len(pairs) != maxKeys+1 || other == nil {
		t.Fatalf("%d pairs, other row %+v", len(pairs), other)
	}
	if other.Bytes != 120 || other.Service != "(other)" || other.SrcZone != "(other)" || other.DstZone != "(other)" || other.Chatty {
		t.Errorf("the shared row is %+v; it holds two pairs of 60 bytes and has no name of its own", *other)
	}
}
