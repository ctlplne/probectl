// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store/tsdb"
)

const restoreSLODoc = `apiVersion: openslo/v1
kind: SLO
metadata:
  name: shop-availability
spec:
  service: shop
  indicator:
    metadata:
      name: shop-success
    spec:
      ratioMetric:
        good:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              test_id: 10000000-0000-4000-8000-0000000000aa
              outcome: success
        total:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              test_id: 10000000-0000-4000-8000-0000000000aa
  timeWindow:
    - duration: 7d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
`

func authoredRestoreSLO(t *testing.T, tenant, doc string) slo.SLO {
	t.Helper()
	def, _, err := slo.ParseAuthored([]byte(doc), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return def
}

// TestRestoreSLORebuildsFromTheTenantsOwnSamples (FX-48, F42): a restart
// rebuilds an SLO's window from the probe success samples the pipeline wrote,
// read tenant-forced: another tenant's samples for the same test ID never
// count, and a wildcard target, which has no exact label, is left to live
// counting.
func TestRestoreSLORebuildsFromTheTenantsOwnSamples(t *testing.T) {
	const red, blue = "00000000-0000-4000-8000-00000000a001", "00000000-0000-4000-8000-00000000a002"
	ctx := context.Background()
	mem := tsdb.NewMemoryWithLimits(48*time.Hour, 0)
	now := time.Now().UTC().Truncate(time.Minute)
	for i := 1; i <= 90; i++ {
		at := now.Add(-time.Duration(i)*time.Minute + 30*time.Second).UnixMilli()
		for tenant, ok := range map[string]bool{red: i%10 != 0, blue: false} {
			value := 0.0
			if ok {
				value = 1
			}
			if err := mem.Write(ctx, []tsdb.Series{{Metric: "probectl_probe_success", TimeMillis: at, Value: value,
				Labels: map[string]string{"tenant_id": tenant, "test_id": "10000000-0000-4000-8000-0000000000aa",
					"canary_type": "http", "agent_id": "edge-1", "server_address": "shop.example"}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	eng := slo.NewEngine(nil).WithClock(func() time.Time { return now })
	redSLO, blueSLO := authoredRestoreSLO(t, red, restoreSLODoc), authoredRestoreSLO(t, blue, restoreSLODoc)
	eng.SetTenantDefinitions(red, []slo.SLO{redSLO})
	eng.SetTenantDefinitions(blue, []slo.SLO{blueSLO})
	srv := New(&config.Config{}, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).WithTSDB(mem).WithSLO(eng)

	if merged, err := srv.RestoreSLO(ctx, red, redSLO); err != nil || merged != 90 {
		t.Fatalf("restored %d minutes for red, want 90", merged)
	}
	red0 := eng.Statuses(red)[0]
	if red0.TotalEvents != 90 || red0.Attainment != 81.0/90 {
		t.Fatalf("red status = %+v; another tenant's failures leaked in, or history was lost", red0)
	}
	if len(eng.Statuses(blue)) != 1 || eng.Statuses(blue)[0].TotalEvents != 0 {
		t.Fatal("restoring one tenant touched another")
	}
	if merged, err := srv.RestoreSLO(ctx, blue, blueSLO); err != nil || merged != 90 || eng.Statuses(blue)[0].Attainment != 0 {
		t.Fatalf("blue restored %d minutes, attainment %v", merged, eng.Statuses(blue)[0].Attainment)
	}
	wildcard := authoredRestoreSLO(t, red, strings.ReplaceAll(strings.ReplaceAll(restoreSLODoc,
		"test_id: 10000000-0000-4000-8000-0000000000aa", "target: shop*"), "name: shop-availability", "name: shop-wide"))
	if merged, err := srv.RestoreSLO(ctx, red, wildcard); err != nil || merged != 0 {
		t.Fatal("a wildcard target cannot be read exactly and must be left to live counting")
	}
}

// TestSLORefresherRestoresEachSLOOnceThenOnceMore: each tenant SLO is
// restored when first seen and once more after the second-pass delay; a
// changed selector is a new SLO to restore.
func TestSLORefresherRestoresEachSLOOnceThenOnceMore(t *testing.T) {
	const tenant = "00000000-0000-4000-8000-00000000a003"
	eng := slo.NewEngine(nil)
	eng.SetTenantDefinitions(tenant, []slo.SLO{authoredRestoreSLO(t, tenant, restoreSLODoc)})
	calls := 0
	r := &SLODefinitionRefresher{engine: eng, loaded: map[string]bool{tenant: true}, passes: []time.Duration{0, time.Hour}}
	r.WithHistoryRestore(func(context.Context, string, slo.SLO) (int, error) { calls++; return 0, nil })
	ctx := context.Background()
	r.RestoreDue(ctx)
	r.RestoreDue(ctx)
	if calls != 1 {
		t.Fatalf("calls = %d, want one before the second pass is due", calls)
	}
	for key, attempt := range r.attempts {
		attempt.first = attempt.first.Add(-2 * time.Hour)
		r.attempts[key] = attempt
	}
	r.RestoreDue(ctx)
	r.RestoreDue(ctx)
	if calls != 2 {
		t.Fatalf("calls = %d, want the second pass once", calls)
	}
	moved := strings.ReplaceAll(restoreSLODoc, "0000000000aa", "0000000000bb")
	eng.SetTenantDefinitions(tenant, []slo.SLO{authoredRestoreSLO(t, tenant, moved)})
	r.RestoreDue(ctx)
	if calls != 3 || len(r.attempts) != 1 {
		t.Fatalf("calls = %d, attempts = %d; a new selector is restored and the old one forgotten", calls, len(r.attempts))
	}
}
