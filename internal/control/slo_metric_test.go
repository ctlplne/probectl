// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"io"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

const metricSLODoc = `apiVersion: openslo/v1
kind: SLO
metadata:
  name: checkout-requests
  annotations:
    probectl.io/burn-windows: "fast:10m/2m@5:critical"
spec:
  service: checkout
  indicator:
    metadata:
      name: checkout-requests
    spec:
      ratioMetric:
        counter: true
        bad:
          metricSource:
            type: Prometheus
            spec:
              query: 'checkout_requests_total{outcome=~"error|timeout"}'
        total:
          metricSource:
            type: Prometheus
            spec:
              query: 'checkout_requests_total'
  timeWindow:
    - duration: 1d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
`

// writeCheckoutCounters writes one tenant's request counters, one reading
// every 30 seconds, by outcome, for the minutes before through.
func writeCheckoutCounters(t *testing.T, mem *tsdb.Memory, tenant string, through time.Time, minutes int, perMinute map[string]float64, start map[string]float64) {
	t.Helper()
	for i := minutes * 2; i >= 1; i-- {
		at := through.Add(-time.Duration(i) * 30 * time.Second)
		step := float64(minutes*2 - i + 1)
		for outcome, rate := range perMinute {
			value := start[outcome] + step*rate/2
			if err := mem.Write(context.Background(), []tsdb.Series{{Metric: "checkout_requests_total", TimeMillis: at.UnixMilli(), Value: value,
				Labels: map[string]string{"tenant_id": tenant, "outcome": outcome, "instance": "shop-1"}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestMetricSLOsReadTheTenantsOwnCountersThenPage (FX-48, F42): a metric SLO
// is fed from its tenant's counters only, regex selector included; the first
// read backfills without paging, and the next minute's read pages.
func TestMetricSLOsReadTheTenantsOwnCountersThenPage(t *testing.T) {
	const red, blue = "00000000-0000-4000-8000-00000000a101", "00000000-0000-4000-8000-00000000a102"
	ctx := context.Background()
	mem := tsdb.NewMemoryWithLimits(48*time.Hour, 0)
	now := time.Now().UTC().Truncate(time.Minute)
	// Red fails 10% of its requests (6 errors + 4 timeouts of 100 a minute);
	// blue fails none. Both have 20 minutes of history.
	writeCheckoutCounters(t, mem, red, now, 20, map[string]float64{"ok": 90, "error": 6, "timeout": 4, "redirect": 0}, map[string]float64{"ok": 1e6})
	writeCheckoutCounters(t, mem, blue, now, 20, map[string]float64{"ok": 100, "error": 0}, nil)
	clock := now.Add(5 * time.Second)
	eng := slo.NewEngine(nil).WithClock(func() time.Time { return clock })
	for _, tenant := range []string{red, blue} {
		def, _, err := slo.ParseAuthored([]byte(metricSLODoc), tenant)
		if err != nil {
			t.Fatal(err)
		}
		eng.SetTenantDefinitions(tenant, []slo.SLO{def})
	}
	srv := New(&config.Config{}, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).WithTSDB(mem).WithSLO(eng)
	read := srv.MetricSLOReader(nil)
	if read == nil {
		t.Fatal("no metric read with an engine and a readable store")
	}
	r := &SLODefinitionRefresher{engine: eng, loaded: map[string]bool{red: true, blue: true}, log: srv.log}
	r.WithMetricSource(read)
	r.MetricDue(ctx, clock)

	redStatus, blueStatus := eng.Statuses(red)[0], eng.Statuses(blue)[0]
	// Each counter's first reading has nothing before it, so the oldest minute
	// holds one 30-second increase: 19.5 minutes of requests.
	if redStatus.TotalEvents != 1950 || math.Abs(redStatus.Attainment-0.9) > 1e-9 || redStatus.Indicator.Kind != "metric" || !redStatus.WindowFilling ||
		!redStatus.DataSince.Equal(now.Add(-20*time.Minute)) {
		t.Fatalf("red status = %+v", redStatus)
	}
	if firing(redStatus) {
		t.Fatal("the backfill paged for a burn that may be over")
	}
	if blueStatus.TotalEvents != 1950 || blueStatus.Attainment != 1 {
		t.Fatalf("blue status = %+v; another tenant's counters leaked in", blueStatus)
	}
	// Within the same minute nothing is read again.
	r.MetricDue(ctx, clock.Add(20*time.Second))
	if len(r.metricRead) != 2 {
		t.Fatalf("reads tracked = %d", len(r.metricRead))
	}
	// One more minute of counters: the next read judges the window and pages.
	next := now.Add(time.Minute)
	writeCheckoutCounters(t, mem, red, next, 1, map[string]float64{"ok": 90, "error": 6, "timeout": 4}, map[string]float64{"ok": 1e6 + 20*90, "error": 20 * 6, "timeout": 20 * 4})
	clock = next.Add(5 * time.Second)
	r.MetricDue(ctx, clock)
	redStatus = eng.Statuses(red)[0]
	if redStatus.TotalEvents != 2050 || !firing(redStatus) {
		t.Fatalf("red after a live minute = %+v", redStatus)
	}
	if firing(eng.Statuses(blue)[0]) {
		t.Fatal("blue paged")
	}
	// A changed selector is a new read; the old one is forgotten.
	moved, _, err := slo.ParseAuthored([]byte(strings.ReplaceAll(metricSLODoc, `error|timeout`, `error`)), red)
	if err != nil {
		t.Fatal(err)
	}
	eng.SetTenantDefinitions(red, []slo.SLO{moved})
	r.MetricDue(ctx, clock)
	if status := eng.Statuses(red)[0]; status.TotalEvents != 2050 || math.Abs(status.Attainment-0.94) > 1e-9 || firing(status) || len(r.metricRead) != 2 {
		t.Fatalf("after the selector changed: %+v, reads %d", status, len(r.metricRead))
	}
}

func firing(status slo.Status) bool {
	for _, burn := range status.BurnRates {
		if burn.Firing {
			return true
		}
	}
	return false
}

func TestMetricSLOReaderNeedsAStoreToRead(t *testing.T) {
	srv := New(&config.Config{}, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).WithSLO(slo.NewEngine(nil))
	if srv.MetricSLOReader(nil) != nil {
		t.Fatal("a metric read was offered with no store to read")
	}
	r := &SLODefinitionRefresher{engine: slo.NewEngine(nil), loaded: map[string]bool{}}
	r.MetricDue(context.Background(), time.Now()) // no read wired: nothing happens
}
