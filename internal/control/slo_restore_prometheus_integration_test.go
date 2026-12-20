// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestRestoreSLOReadsPrometheusHistoryPerTenant (FX-48, F42): after a
// restart, an SLO's window comes back from the probe success samples in a
// real Prometheus, read tenant-forced, so another tenant's samples for the
// same test ID never count.
func TestRestoreSLOReadsPrometheusHistoryPerTenant(t *testing.T) {
	promURL := os.Getenv("PROBECTL_PROM_URL")
	if promURL == "" {
		testsupport.SkipOrFatal(t, "set PROBECTL_PROM_URL to the integration remote-write receiver")
	}
	writer := tsdb.NewPrometheus(promURL)
	upstream := promapi.NewUpstream(promURL)
	if caFile := os.Getenv("PROBECTL_TEST_PROM_CA_FILE"); caFile != "" {
		client, err := crypto.HardenedHTTPClientWithCAFile(30*time.Second, caFile)
		if err != nil {
			t.Fatal(err)
		}
		writer = tsdb.NewPrometheusWithClient(promURL, client)
		upstream = promapi.NewUpstreamWithClient(promURL, client)
	}
	ctx := context.Background()
	red, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	blue, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, tenant := range []string{red, blue} {
			if _, err := writer.DeleteTenant(cleanup, tenant); err != nil {
				t.Error(err)
			}
		}
	})
	now := time.Now().UTC().Truncate(time.Minute)
	for i := 45; i >= 1; i-- {
		at := now.Add(-time.Duration(i)*time.Minute + 30*time.Second).UnixMilli()
		var batch []tsdb.Series
		for tenant, ok := range map[string]bool{red: i%9 != 0, blue: false} {
			value := 0.0
			if ok {
				value = 1
			}
			batch = append(batch, tsdb.Series{Metric: "probectl_probe_success", TimeMillis: at, Value: value,
				Labels: map[string]string{"tenant_id": tenant, "test_id": "10000000-0000-4000-8000-0000000000aa",
					"canary_type": "http", "agent_id": "edge-1", "server_address": "shop.example"}})
		}
		if err := writer.Write(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	eng := slo.NewEngine(nil).WithClock(func() time.Time { return now })
	redSLO, blueSLO := authoredRestoreSLO(t, red, restoreSLODoc), authoredRestoreSLO(t, blue, restoreSLODoc)
	eng.SetTenantDefinitions(red, []slo.SLO{redSLO})
	eng.SetTenantDefinitions(blue, []slo.SLO{blueSLO})
	srv := New(&config.Config{}, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).
		WithTSDB(writer).WithPromUpstream(upstream).WithSLO(eng)

	merged := 0
	for deadline := time.Now().Add(15 * time.Second); merged == 0 && time.Now().Before(deadline); {
		if merged, _ = srv.RestoreSLO(ctx, red, redSLO); merged == 0 {
			time.Sleep(500 * time.Millisecond) // remote write becomes queryable shortly
		}
	}
	status := eng.Statuses(red)[0]
	if merged != 45 || status.TotalEvents != 45 || status.Attainment != 40.0/45 {
		t.Fatalf("merged %d, status %+v; want 45 minutes at 40/45", merged, status)
	}
	if eng.Statuses(blue)[0].TotalEvents != 0 {
		t.Fatal("restoring one tenant touched another")
	}
	if merged, err := srv.RestoreSLO(ctx, blue, blueSLO); err != nil || merged != 45 || eng.Statuses(blue)[0].Attainment != 0 {
		t.Fatalf("blue merged %d at attainment %v", merged, eng.Statuses(blue)[0].Attainment)
	}
}
