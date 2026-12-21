// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/promapi"
)

// metricDoc is a request-error SLO over the tenant's own counters. part is
// "good" or "bad"; ladder is an optional burn-windows annotation.
func metricDoc(name, part, partQuery, totalQuery, ladder string) string {
	annotations := ""
	if ladder != "" {
		annotations = "\n  annotations:\n    probectl.io/burn-windows: \"" + ladder + "\""
	}
	return `apiVersion: openslo/v1
kind: SLO
metadata:
  name: ` + name + annotations + `
spec:
  service: checkout
  indicator:
    metadata:
      name: checkout-requests
    spec:
      ratioMetric:
        counter: true
        ` + part + `:
          metricSource:
            type: Prometheus
            spec:
              query: '` + partQuery + `'
        total:
          metricSource:
            type: Prometheus
            spec:
              query: '` + totalQuery + `'
  timeWindow:
    - duration: 1d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
`
}

const (
	errorsQuery   = `checkout_requests_total{outcome="error"}`
	requestsQuery = `checkout_requests_total`
)

func TestMetricIndicatorParsesStrictlyAndRoundTrips(t *testing.T) {
	for _, part := range []string{"good", "bad"} {
		query := errorsQuery
		if part == "good" {
			query = `checkout_requests_total{outcome=~"ok|redirect"}`
		}
		def, err := Parse([]byte(metricDoc("checkout-requests", part, query, requestsQuery, "")))
		if err != nil {
			t.Fatalf("%s: %v", part, err)
		}
		if def.Metric == nil || def.Metric.CountsBad() != (part == "bad") || def.Metric.Total.Metric != "checkout_requests_total" || def.Target != "" || def.TestID != "" {
			t.Fatalf("%s: metric indicator lost: %+v", part, def.Metric)
		}
		if def.Matches("http", "checkout.example", "11111111-1111-4111-8111-111111111111") || def.Matches("", "", "x") || def.TargetMatches("") {
			t.Fatalf("%s: a metric SLO was fed synthetic results", part)
		}
		exported, err := def.Export()
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(exported)
		if err != nil || !again.sameSelector(def) || again.Metric.String() == "" {
			t.Fatalf("%s: export does not round-trip: %v\n%s", part, err, exported)
		}
		if indicator := indicatorOf(def); indicator.Kind != "metric" || indicator.Total != def.Metric.Total.String() || (indicator.Bad == "") != (part == "good") {
			t.Fatalf("%s: status indicator %+v", part, indicator)
		}
	}
	probe := parsed(t)
	if indicator := indicatorOf(probe); indicator.Kind != "probe" || indicator.Target != "checkout.acme.example" || indicator.CanaryType != "http" {
		t.Fatalf("probe status indicator %+v", indicator)
	}
}

func TestMetricIndicatorRefusesWhatItCannotScope(t *testing.T) {
	valid := metricDoc("x", "bad", errorsQuery, requestsQuery, "")
	for name, doc := range map[string]string{
		"no counter flag":      strings.Replace(valid, "        counter: true\n", "", 1),
		"counter false":        strings.Replace(valid, "counter: true", "counter: false", 1),
		"a function":           metricDoc("x", "bad", `rate(checkout_requests_total[5m])`, requestsQuery, ""),
		"an operator":          metricDoc("x", "bad", errorsQuery+` / 2`, requestsQuery, ""),
		"no metric name":       metricDoc("x", "bad", `{outcome="error"}`, requestsQuery, ""),
		"a tenant label":       metricDoc("x", "bad", `checkout_requests_total{tenant_id="other"}`, requestsQuery, ""),
		"a name matcher":       metricDoc("x", "bad", `checkout_requests_total{__name__="other"}`, requestsQuery, ""),
		"too long":             metricDoc("x", "bad", `checkout_requests_total{a="`+strings.Repeat("x", maxMetricQueryBytes)+`"}`, requestsQuery, ""),
		"an extra spec key":    strings.Replace(valid, "              query: '"+requestsQuery+"'", "              query: '"+requestsQuery+"'\n              url: http://elsewhere.example", 1),
		"good and bad":         strings.Replace(valid, "        total:", "        good:\n          metricSource:\n            type: Prometheus\n            spec:\n              query: 'a'\n        total:", 1),
		"mixed source types":   strings.Replace(valid, "            type: Prometheus\n            spec:\n              query: '"+errorsQuery+"'", "            type: probectl\n            spec:\n              query: '"+errorsQuery+"'", 1),
		"counter on a probe":   strings.Replace(checkoutSLO, "      ratioMetric:\n", "      ratioMetric:\n        counter: true\n", 1),
		"bad on a probe":       strings.Replace(checkoutSLO, "        total:", "        bad:\n          metricSource:\n            type: probectl\n            spec:\n              target: x\n        total:", 1),
		"an unknown type":      strings.Replace(valid, "type: Prometheus", "type: Datadog", 2),
		"an unknown ratio key": strings.Replace(valid, "        counter: true\n", "        counter: true\n        raw: true\n", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func series(points ...float64) promapi.ResultSeries {
	out := promapi.ResultSeries{Metric: "checkout_requests_total"}
	for i := 0; i+1 < len(points); i += 2 {
		out.Points = append(out.Points, promapi.Point{TimeMillis: int64(points[i]), Value: points[i+1]})
	}
	return out
}

func TestCounterMinutesCountIncreasesResetsAndSkewExactly(t *testing.T) {
	from := sloT.Add(-3 * time.Minute)
	at := func(minute int, second int) float64 {
		return float64(from.Add(time.Duration(minute)*time.Minute + time.Duration(second)*time.Second).UnixMilli())
	}
	// Two instances of the total counter: one is read just before from (its
	// first in-range increase counts), the other resets in minute 1.
	total := []promapi.ResultSeries{
		series(at(-1, 30), 1000, at(0, 30), 1100, at(1, 30), 1200, at(2, 30), 1300),
		series(at(0, 0), 50, at(0, 45), 70, at(1, 15), 5, at(2, 15), 25),
	}
	// The error counter's last reading (NaN, a staleness marker) is skipped.
	errors := []promapi.ResultSeries{series(at(-1, 30), 0, at(0, 30), 4, at(1, 30), 6, at(2, 30), 7, at(2, 40), math.NaN())}
	minutes := CounterMinutes(errors, true, total, from, from.Add(3*time.Minute))
	want := []RestoredMinute{
		{Minute: from, Good: 116, Total: 120},
		{Minute: from.Add(time.Minute), Good: 103, Total: 105},
		{Minute: from.Add(2 * time.Minute), Good: 119, Total: 120},
	}
	if len(minutes) != len(want) {
		t.Fatalf("minutes = %+v", minutes)
	}
	for i := range want {
		if minutes[i] != want[i] {
			t.Fatalf("minute %d = %+v, want %+v", i, minutes[i], want[i])
		}
	}
	// The same series as good counts: good = the part itself.
	good := CounterMinutes(errors, false, total, from, from.Add(3*time.Minute))
	if good[0].Good != 4 || good[1].Good != 2 || good[2].Good != 1 {
		t.Fatalf("good minutes = %+v", good)
	}
	// A part ahead of its total is held, not credited, until the total
	// catches up; fractions carry so the window's sums stay exact.
	skew := CounterMinutes([]promapi.ResultSeries{series(at(-1, 0), 0, at(0, 10), 9.5, at(1, 10), 10)},
		false, []promapi.ResultSeries{series(at(-1, 0), 0, at(0, 20), 4.5, at(1, 20), 10)}, from, from.Add(2*time.Minute))
	if len(skew) != 2 || skew[0] != (RestoredMinute{Minute: from, Good: 4, Total: 4}) || skew[1] != (RestoredMinute{Minute: from.Add(time.Minute), Good: 6, Total: 6}) {
		t.Fatalf("skewed minutes = %+v", skew)
	}
	if len(CounterMinutes(nil, true, nil, from, from.Add(time.Hour))) != 0 {
		t.Fatal("minutes appeared from no series")
	}
}

func TestMetricMinutesBackfillQuietlyThenPageAndStayWithTheirTenant(t *testing.T) {
	now := sloT
	e := NewEngine(nil).WithClock(func() time.Time { return now })
	ladder := "fast:10m/2m@5:critical"
	def := authored(t, "tenant-a", metricDoc("checkout-requests", "bad", errorsQuery, requestsQuery, ladder))
	e.SetTenantDefinitions("tenant-a", []SLO{def})
	e.SetTenantDefinitions("tenant-b", []SLO{authored(t, "tenant-b", metricDoc("checkout-requests", "bad", errorsQuery, requestsQuery, ladder))})
	burning := make([]RestoredMinute, 0, 30)
	for i := 30; i >= 1; i-- {
		burning = append(burning, RestoredMinute{Minute: now.Add(-time.Duration(i) * time.Minute), Good: 90, Total: 100})
	}
	if sigs, set := e.ObserveMetricMinutes("tenant-a", def, burning, false); len(sigs) != 0 || set != 30 {
		t.Fatalf("backfill paged or lost minutes: %d signals, %d set", len(sigs), set)
	}
	status := e.Statuses("tenant-a")[0]
	if status.TotalEvents != 3000 || math.Abs(status.Attainment-0.9) > 1e-9 || !status.DataSince.Equal(now.Add(-30*time.Minute)) || !status.WindowFilling || status.Indicator.Kind != "metric" {
		t.Fatalf("backfilled status = %+v", status)
	}
	// The next read repeats the overlap and adds a minute: replaced, not added.
	now = now.Add(time.Minute)
	sigs, _ := e.ObserveMetricMinutes("tenant-a", def, append(burning[20:], RestoredMinute{Minute: sloT, Good: 90, Total: 100}), true)
	if len(sigs) != 1 || sigs[0].TenantID != "tenant-a" || sigs[0].Attributes["slo.name"] != "checkout-requests" || sigs[0].Kind != "slo.burn_rate" {
		t.Fatalf("live read did not page once: %+v", sigs)
	}
	if status := e.Statuses("tenant-a")[0]; status.TotalEvents != 3100 {
		t.Fatalf("an overlap minute counted twice: %d events", status.TotalEvents)
	}
	if again, _ := e.ObserveMetricMinutes("tenant-a", def, burning[25:], true); len(again) != 0 {
		t.Fatal("a firing window paged again")
	}
	if b := e.Statuses("tenant-b")[0]; b.TotalEvents != 0 || !b.DataSince.IsZero() {
		t.Fatalf("tenant-b saw tenant-a's minutes: %+v", b)
	}
	// A synthetic result never feeds a metric SLO.
	if sigs := e.ObserveResult("tenant-a", "http", "checkout.example", "x", false, now); len(sigs) != 0 || e.Statuses("tenant-a")[0].TotalEvents != 3100 {
		t.Fatal("a synthetic result fed a metric SLO")
	}
	// A read for a selector the tenant has since changed sets nothing.
	changed := authored(t, "tenant-a", metricDoc("checkout-requests", "bad", `checkout_requests_total{outcome="timeout"}`, requestsQuery, ladder))
	e.SetTenantDefinitions("tenant-a", []SLO{changed})
	if _, set := e.ObserveMetricMinutes("tenant-a", def, burning, true); set != 0 {
		t.Fatal("a stale selector's read was counted")
	}
	if status := e.Statuses("tenant-a")[0]; status.TotalEvents != 0 || status.Indicator.Bad != changed.Metric.Bad.String() {
		t.Fatalf("a changed selector kept the old minutes: %+v", status)
	}
}
