// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
)

var sloT = time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)

const checkoutSLO = `apiVersion: openslo/v1
kind: SLO
metadata:
  name: checkout-availability
  displayName: Checkout availability
  labels:
    team: payments
spec:
  description: HTTP probes against the checkout edge.
  service: checkout
  indicator:
    metadata:
      name: checkout-probe-success
    spec:
      ratioMetric:
        good:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              target: checkout.acme.example
              outcome: success
        total:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              target: checkout.acme.example
  timeWindow:
    - duration: 30d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
`

func parsed(t *testing.T) SLO {
	t.Helper()
	s, err := Parse([]byte(checkoutSLO))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// --- OpenSLO conformance: import → export round-trip ---

func TestOpenSLORoundTrip(t *testing.T) {
	s := parsed(t)
	if s.Name != "checkout-availability" || s.Service != "checkout" || s.Team != "payments" ||
		s.Objective != 0.99 || s.Window != 30*24*time.Hour || s.CanaryType != "http" {
		t.Fatalf("parsed = %+v", s)
	}
	out, err := s.Export()
	if err != nil {
		t.Fatal(err)
	}
	// Re-import the export: semantically identical (lossless round-trip).
	s2, err := Parse(out)
	if err != nil {
		t.Fatalf("re-import failed: %v\n%s", err, out)
	}
	if s2.Name != s.Name || s2.Objective != s.Objective || s2.Window != s.Window ||
		s2.Service != s.Service || s2.Team != s.Team || s2.Target != s.Target {
		t.Fatalf("round-trip drift:\nin:  %+v\nout: %+v", s, s2)
	}
	// The export still says OpenSLO.
	if !strings.Contains(string(out), "apiVersion: openslo/v1") || !strings.Contains(string(out), "kind: SLO") {
		t.Fatalf("export shape:\n%s", out)
	}
}

func TestOpenSLOStrictness(t *testing.T) {
	cases := map[string]string{
		"wrong apiVersion": strings.Replace(checkoutSLO, "openslo/v1", "openslo/v2alpha", 1),
		"wrong kind":       strings.Replace(checkoutSLO, "kind: SLO", "kind: Service", 1),
		"bad target":       strings.Replace(checkoutSLO, "target: 0.99", "target: 1.5", 1),
		"bad window":       strings.Replace(checkoutSLO, "duration: 30d", "duration: fortnight", 1),
		"calendar window":  strings.Replace(checkoutSLO, "isRolling: true", "isRolling: false", 1),
		"wrong budgeting":  strings.Replace(checkoutSLO, "Occurrences", "Timeslices", 1),
		"unknown field":    checkoutSLO + "  notAField: true\n",
		"missing outcome":  strings.Replace(checkoutSLO, "              outcome: success\n", "", 1),
		// Misspelled on both sides, the two agreed that it was empty.
		"misspelled key": strings.ReplaceAll(checkoutSLO, "canary_type", "canary_typ"),
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "misspelled key" && !strings.Contains(err.Error(), `"canary_typ"`) {
			t.Errorf("the refusal does not name the key: %v", err)
		}
	}
}

// --- SLI computation + error budget ---

func TestSLIComputationAndBudget(t *testing.T) {
	e := NewEngine([]SLO{parsed(t)})
	e.clock = func() time.Time { return sloT.Add(100 * time.Minute) }

	// 99% objective; feed 96 good + 4 bad = 96% attainment over the window.
	at := sloT
	for i := 0; i < 100; i++ {
		ok := i%25 != 0 // 4 failures
		e.ObserveResult("t1", "http", "checkout.acme.example", "", ok, at.Add(time.Duration(i)*time.Minute))
	}
	sts := e.Statuses("t1")
	if len(sts) != 1 {
		t.Fatalf("statuses = %d", len(sts))
	}
	st := sts[0]
	if st.TotalEvents != 100 || st.ColdStart {
		t.Fatalf("events=%d cold=%v", st.TotalEvents, st.ColdStart)
	}
	if st.Attainment < 0.959 || st.Attainment > 0.961 {
		t.Fatalf("attainment = %.4f, want 0.96", st.Attainment)
	}
	// 4% errors against a 1% budget → budget fully exhausted (clamped to 0).
	if st.ErrorBudgetRemaining != 0 {
		t.Fatalf("budget remaining = %.4f, want 0", st.ErrorBudgetRemaining)
	}
	// Mismatched streams never count.
	e.ObserveResult("t1", "dns", "checkout.acme.example", "", false, sloT)
	e.ObserveResult("t1", "http", "other.example", "", false, sloT)
	if got := e.Statuses("t1")[0].TotalEvents; got != 100 {
		t.Fatalf("non-matching results counted: %d", got)
	}
	// Tenant isolation: another tenant is cold and empty.
	other := e.Statuses("t2")[0]
	if other.TotalEvents != 0 || !other.ColdStart {
		t.Fatalf("cross-tenant SLI state: %+v", other)
	}
}

// --- multi-window burn-rate alerting ---

// feed pushes n results at a per-minute cadence ending at `end`.
func feed(e *Engine, tenant string, ok bool, n int, end time.Time, gap time.Duration) {
	for i := n - 1; i >= 0; i-- {
		e.ObserveResult(tenant, "http", "checkout.acme.example", "", ok, end.Add(-time.Duration(i)*gap))
	}
}

func TestBurnRateAlertingMultiWindow(t *testing.T) {
	e := NewEngine([]SLO{parsed(t)})

	// A healthy baseline: 200 successes over ~3.3h.
	end := sloT.Add(4 * time.Hour)
	feed(e, "t1", true, 200, end.Add(-30*time.Minute), time.Minute)

	// HARD OUTAGE: everything fails for 30 minutes (one probe/min). The fast
	// window (1h+5m @14.4x) must fire: 100% errors / 1% budget = burn 100.
	var fired []incident.Signal
	for i := 0; i < 30; i++ {
		fired = append(fired, e.ObserveResult("t1", "http", "checkout.acme.example", "", false, end.Add(time.Duration(i)*time.Minute))...)
	}
	if len(fired) == 0 {
		t.Fatal("hard outage raised no burn alert")
	}
	// The FAST window (1h+5m @14.4x) must fire with page severity during a
	// hard outage; the slow/ticket window may legitimately fire too.
	var fast *incident.Signal
	for i := range fired {
		if fired[i].Attributes["slo.window"] == "fast" {
			fast = &fired[i]
		}
	}
	if fast == nil {
		t.Fatalf("fast window never fired; got %+v", fired)
	}
	if fast.Kind != "slo.burn_rate" || fast.Plane != "slo" || fast.Severity != incident.SeverityCritical {
		t.Fatalf("signal = %+v", fast)
	}
	if fast.Attributes["slo.name"] != "checkout-availability" || fast.Attributes["slo.team"] != "payments" {
		t.Fatalf("attrs = %+v", fast.Attributes)
	}
	// Latching: the same episode never re-fires the same window.
	names := map[string]int{}
	for _, s := range fired {
		names[s.Attributes["slo.window"]]++
	}
	for w, n := range names {
		if n > 1 {
			t.Fatalf("window %s fired %d times in one episode", w, n)
		}
	}

	// The status view shows the firing windows.
	var firing int
	for _, br := range e.Statuses("t1")[0].BurnRates {
		if br.Firing {
			firing++
		}
	}
	if firing == 0 {
		t.Fatal("status shows no firing windows during an outage")
	}
}

// "checkout is burning error budget at 10.4x over 72h0m0s", and the incident of it stayed open for three days after the
// checkout worked again.
func TestAMissedGoalIsToldInWordsAndEnds(t *testing.T) {
	e := NewEngine([]SLO{parsed(t)})
	end := sloT.Add(4 * time.Hour)
	feed(e, "t1", true, 200, end.Add(-time.Minute), time.Minute)
	raised := map[string]incident.Signal{}
	for i := range 20 {
		for _, sig := range e.ObserveResult("t1", "http", "checkout.acme.example", "", false, end.Add(time.Duration(i)*time.Minute)) {
			if sig.Kind != "slo.burn_rate" || sig.Ends {
				t.Fatalf("during the outage: %+v", sig)
			}
			raised[sig.Attributes["slo.window"]] = sig
		}
	}
	fast := raised["fast"]
	if !strings.HasSuffix(fast.Title, " fails more often than its goal allows") {
		t.Errorf("title = %q", fast.Title)
	}
	for _, part := range []string{"of the checks failed in the last 5 minutes, and ", "in the last 60 minutes. The goal of 99% allows 1%. At this pace, the error budget for "} {
		if !strings.Contains(fast.Summary, part) {
			t.Errorf("summary = %q, want %q in it", fast.Summary, part)
		}
	}

	// It works again. The fast alarm is over within minutes, although the hour before still has the outage in it.
	over := map[string]time.Duration{}
	for i := range 60 {
		for _, sig := range e.ObserveResult("t1", "http", "checkout.acme.example", "", true, end.Add(time.Duration(20+i)*time.Minute)) {
			before := raised[sig.Attributes["slo.window"]]
			if sig.Kind != "slo.over" || !sig.Ends || sig.Attributes[incident.FindingAttribute] == "" || sig.Attributes[incident.FindingAttribute] != before.Attributes[incident.FindingAttribute] {
				t.Fatalf("after the outage: %+v, which has to end %+v", sig, before)
			}
			over[sig.Attributes["slo.window"]] = time.Duration(i) * time.Minute
		}
	}
	if at, ended := over["fast"]; !ended || at > 6*time.Minute {
		t.Errorf("ended %v; want the fast alarm over within six minutes", over)
	}
	if _, ended := over["medium"]; !ended {
		t.Errorf("ended %v; want the alarm of the last half hour over within the hour", over)
	}
}

func TestDurationsAndSharesAreWrittenAsOneSaysThem(t *testing.T) {
	parsedObjective := 0.999 // not a constant: 1 - 0.999 is 0.0010000000000000009 at run time
	for d, want := range map[time.Duration]string{5 * time.Minute: "5 minutes", time.Hour: "60 minutes", 6 * time.Hour: "6 hours", 72 * time.Hour: "3 days", time.Minute: "1 minute"} {
		if got := spoken(d); got != want {
			t.Errorf("%s = %q, want %q", d, got, want)
		}
	}
	for share, want := range map[float64]string{0.001: "0.1%", 0.9995: "99.95%", 0.12: "12%", 0: "0%", 1 - parsedObjective: "0.1%"} {
		if got := percent(share); got != want {
			t.Errorf("%v = %q, want %q", share, got, want)
		}
	}
}

func TestBurnRateNoNoiseAndColdStart(t *testing.T) {
	e := NewEngine([]SLO{parsed(t)})
	end := sloT.Add(4 * time.Hour)

	// Cold start: 10 hard failures with no baseline → silent.
	var sigs []incident.Signal
	for i := 0; i < 10; i++ {
		sigs = append(sigs, e.ObserveResult("t1", "http", "checkout.acme.example", "", false, end.Add(time.Duration(i)*time.Second))...)
	}
	if len(sigs) != 0 {
		t.Fatalf("cold start alerted: %+v", sigs)
	}
	if !e.Statuses("t1")[0].ColdStart {
		t.Fatal("cold_start flag missing")
	}

	// A blip on a healthy stream: 1 failure in 200 (0.5% errors ≈ burn 0.5
	// against the 1% budget) → quiet on every window.
	e2 := NewEngine([]SLO{parsed(t)})
	feed(e2, "t1", true, 199, end, time.Minute)
	if got := e2.ObserveResult("t1", "http", "checkout.acme.example", "", false, end.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("single blip alerted: %+v", got)
	}
}

// --- restart honesty: the in-RAM budget must not read false-healthy (AI-06) ---

// TestSLORestartWindowFillingHonesty proves the CORRECT-008 contract: the engine
// is in-RAM, so a control-plane restart (modeled as a fresh engine, exactly what
// serve_runtime builds at boot) resets the budget accumulators. A burned budget
// is not reconstructable from the live stream within the window, so a fresh
// engine must NOT present its empty/partial window as a full-window healthy
// budget — it surfaces WindowFilling=true until a full budget window has elapsed.
func TestSLORestartWindowFillingHonesty(t *testing.T) {
	s := parsed(t) // 30d window, 0.99 objective
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base.Add(s.Window) // the "restart" instant: a full window after base

	// --- before restart: a genuinely burned budget over a FULL, elapsed window.
	clk := base
	e1 := NewEngine([]SLO{s}).WithClock(func() time.Time { return clk })
	// 60 probes spread across the 30d window, half failing → 50% attainment,
	// which blows the 1% error budget. dataSince pins at base (the clock during
	// every ObserveResult), so by `now` a full window has elapsed.
	for i := 0; i < 60; i++ {
		at := base.Add(time.Duration(i) * 12 * time.Hour)
		e1.ObserveResult("t1", "http", "checkout.acme.example", "", i%2 == 0, at)
	}
	clk = now
	before := e1.Statuses("t1")[0]
	if before.ColdStart {
		t.Fatalf("pre-restart: unexpectedly cold (events=%d)", before.TotalEvents)
	}
	if before.ErrorBudgetRemaining != 0 || before.Attainment > 0.51 {
		t.Fatalf("pre-restart budget not burned: attainment=%.4f budget=%.4f", before.Attainment, before.ErrorBudgetRemaining)
	}
	if before.WindowFilling {
		t.Fatalf("pre-restart: a full window has elapsed — WindowFilling must be false; data_since=%s now=%s", before.DataSince, now)
	}

	// --- simulated restart (a): a brand-new engine with nothing replayed yet.
	// The budget mechanically reads 1.0 over an empty window; that is NOT a
	// healthy full-window pass and must be flagged.
	e2 := NewEngine([]SLO{s}).WithClock(func() time.Time { return now })
	cold := e2.Statuses("t1")[0]
	if cold.ErrorBudgetRemaining != 1.0 || cold.Attainment != 1.0 {
		t.Fatalf("post-restart cold fixture assumption broken: attainment=%.4f budget=%.4f", cold.Attainment, cold.ErrorBudgetRemaining)
	}
	if !cold.WindowFilling {
		t.Fatal("post-restart cold engine reports a full-window healthy budget (WindowFilling=false) — the false-healthy regression")
	}

	// --- simulated restart (b): the gap ColdStart alone misses. >50 fresh events
	// accrue within minutes of the restart, flipping cold_start to false while the
	// 30d window is still essentially empty. WindowFilling must stay true.
	e3 := NewEngine([]SLO{s}).WithClock(func() time.Time { return now })
	for i := 0; i < 60; i++ {
		e3.ObserveResult("t1", "http", "checkout.acme.example", "", true, now.Add(-time.Duration(i)*time.Minute))
	}
	warm := e3.Statuses("t1")[0]
	if warm.ColdStart {
		t.Fatalf("post-restart: expected cold_start=false after %d events", warm.TotalEvents)
	}
	if !warm.WindowFilling {
		t.Fatal("post-restart: cold_start cleared but the budget window is minutes old — WindowFilling must stay true (false-healthy regression)")
	}

	// Per-tenant isolation: a tenant that produced nothing on the fresh engine is
	// its own filling, empty window — never another tenant's burned budget.
	other := e3.Statuses("t2")[0]
	if other.TotalEvents != 0 || !other.WindowFilling || !other.ColdStart {
		t.Fatalf("cross-tenant restart state leaked: %+v", other)
	}
}

// --- the S43 what-if seam ---

func TestImpactedSLOs(t *testing.T) {
	e := NewEngine([]SLO{parsed(t)})
	got := e.ImpactedSLOs("t1", []string{"service:checkout"}, nil)
	if len(got) != 1 || got[0] != "checkout-availability" {
		t.Fatalf("by service: %v", got)
	}
	got = e.ImpactedSLOs("t1", nil, []string{"host:checkout.acme.example"})
	if len(got) != 1 {
		t.Fatalf("by host: %v", got)
	}
	if got = e.ImpactedSLOs("t1", []string{"service:unrelated"}, []string{"host:198.51.100.1"}); len(got) != 0 {
		t.Fatalf("unrelated impact: %v", got)
	}
}

// --- loader ---

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	second := strings.Replace(checkoutSLO, "checkout-availability", "checkout-latency", 1)
	if err := os.WriteFile(filepath.Join(dir, "slos.yaml"),
		[]byte(checkoutSLO+"\n---\n"+second), 0o600); err != nil {
		t.Fatal(err)
	}
	slos, err := LoadDir(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(slos) != 2 {
		t.Fatalf("loaded %d", len(slos))
	}
	// Duplicates and malformed files fail closed.
	if err := os.WriteFile(filepath.Join(dir, "dup.yaml"), []byte(checkoutSLO), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir, false); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate accepted: %v", err)
	}
	if _, err := LoadDir("/does/not/exist", false); err == nil {
		t.Fatal("missing dir accepted")
	}
	if got, err := LoadDir("", false); err != nil || got != nil {
		t.Fatalf("empty dir config: %v %v", got, err)
	}
}

func TestLoadDirBoundsDefinitionFile(t *testing.T) {
	const boundary = maxDefinitionFileBytes
	definitionAtSize := func(t *testing.T, size int) []byte {
		t.Helper()
		if size < len(checkoutSLO)+2 {
			t.Fatalf("definition fixture size %d is too small", size)
		}
		return []byte(checkoutSLO + "\n#" + strings.Repeat("x", size-len(checkoutSLO)-2))
	}

	t.Run("maximum valid", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(
			filepath.Join(dir, "maximum.yaml"),
			definitionAtSize(t, boundary),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		definitions, err := LoadDir(dir, false)
		if err != nil || len(definitions) != 1 {
			t.Fatalf("maximum-valid definition: definitions=%d err=%v", len(definitions), err)
		}
	})

	t.Run("one past", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(
			filepath.Join(dir, "oversized.yaml"),
			definitionAtSize(t, boundary+1),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir, false); err == nil ||
			!strings.Contains(err.Error(), "exceeds 1048576-byte limit") {
			t.Fatalf("one-past definition error = %v, want explicit size refusal", err)
		}
	})
}

func TestParseWindow(t *testing.T) {
	cases := map[string]time.Duration{"30d": 720 * time.Hour, "4w": 672 * time.Hour, "12h": 12 * time.Hour, "30m": 30 * time.Minute}
	for raw, want := range cases {
		got, err := ParseWindow(raw)
		if err != nil || got != want {
			t.Errorf("ParseWindow(%s) = %v, %v", raw, got, err)
		}
	}
	for _, bad := range []string{"", "d", "30", "-3d", "3y"} {
		if _, err := ParseWindow(bad); err == nil {
			t.Errorf("ParseWindow(%q) accepted", bad)
		}
	}
}

func ExampleSLO_Matches() {
	s := SLO{Target: "api.*", CanaryType: "http"}
	fmt.Println(s.Matches("http", "api.acme.example", ""), s.Matches("dns", "api.acme.example", ""))
	// Output: true false
}

// DPR-068: definitions are tenant-bound. Another tenant neither feeds nor
// sees them, and the multi-tenant loader refuses an unbound definition.
func TestTenantBoundDefinitionsStayWithTheirTenant(t *testing.T) {
	mk := func(name, tenant string) SLO {
		doc := strings.Replace(checkoutSLO, "name: checkout-availability", "name: "+name, 1)
		if tenant != "" {
			doc = strings.Replace(doc, "labels:", "labels:\n    tenant: "+tenant, 1)
		}
		s, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if s.TenantID != tenant {
			t.Fatalf("tenant = %q, want %q", s.TenantID, tenant)
		}
		return s
	}
	acme, globex, shared := mk("acme-checkout", "t-acme"), mk("globex-checkout", "t-globex"), mk("shared-checkout", "")
	e := NewEngine([]SLO{acme, globex, shared})
	names := func(list []SLO) []string {
		out := []string{}
		for _, s := range list {
			out = append(out, s.Name)
		}
		return out
	}
	if got := names(e.SLOsFor("t-acme")); strings.Join(got, ",") != "acme-checkout,shared-checkout" {
		t.Fatalf("acme sees %v", got)
	}
	if got := names(e.SLOsFor("t-globex")); strings.Join(got, ",") != "globex-checkout,shared-checkout" {
		t.Fatalf("globex sees %v", got)
	}
	at := time.Now()
	e.ObserveResult("t-acme", "http", "checkout.acme.example", "", false, at)
	for _, st := range e.Statuses("t-globex") {
		if st.Name == "acme-checkout" {
			t.Fatal("globex lists acme's definition")
		}
		if st.TotalEvents != 0 && st.Name == "shared-checkout" {
			t.Fatalf("acme's result fed globex's view of the shared definition: %+v", st)
		}
	}
	if imp := e.ImpactedSLOs("t-globex", []string{"service:checkout"}, nil); strings.Contains(strings.Join(imp, ","), "acme-checkout") {
		t.Fatalf("globex what-if lists acme's definition: %v", imp)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "shared.yaml"), []byte(checkoutSLO), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir, true); err == nil || !strings.Contains(err.Error(), "labels.tenant") {
		t.Fatalf("multi-tenant load must refuse an unbound definition, got %v", err)
	}
	if _, err := LoadDir(dir, false); err != nil {
		t.Fatalf("single-tenant load: %v", err)
	}
}

func TestSLOEvaluationStartsAtEachObjectivesFirstObservation(t *testing.T) {
	first := parsed(t)
	first.TenantID = "tenant-a"
	second := first
	second.Name = "on-demand-service"
	second.Target = "on-demand.example"
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base
	engine := NewEngine([]SLO{first, second}).WithClock(func() time.Time { return now })
	engine.ObserveResult("tenant-a", "http", "unrelated.example", "", true, now)

	before := engine.Statuses("tenant-a")
	if len(before) != 2 {
		t.Fatal("expected both configured objectives", before)
	}
	for _, status := range before {
		if !status.WindowFilling || !status.ColdStart || !status.DataSince.IsZero() {
			t.Fatal("an unobserved objective gained a coverage timestamp", status)
		}
	}
	for sample := range 60 {
		now = base.Add(first.Window * time.Duration(sample) / 60)
		engine.ObserveResult("tenant-a", "http", first.Target, "", true, now)
	}
	now = base.Add(first.Window + time.Minute)
	engine.ObserveResult("tenant-a", "http", first.Target, "", true, now)
	for range MinEvents {
		engine.ObserveResult("tenant-a", "http", second.Target, "", true, now)
	}
	for _, status := range engine.Statuses("tenant-a") {
		switch status.Name {
		case first.Name:
			if status.WindowFilling || status.ColdStart || !status.DataSince.Equal(base) {
				t.Fatal("the original objective lost its observation boundary", status)
			}
		case second.Name:
			if !status.WindowFilling || status.ColdStart || !status.DataSince.Equal(now) {
				t.Fatal("fresh samples inherited the older objective's coverage", status)
			}
		default:
			t.Fatal("unexpected SLO", status.Name)
		}
	}
	if sibling := engine.Statuses("tenant-b"); len(sibling) != 0 {
		t.Fatal("objectives or their evaluation clocks leaked to another tenant", sibling)
	}
}
