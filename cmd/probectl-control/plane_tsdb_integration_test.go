// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && !probectl_core

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestPinnedTenantSeriesStayOnTheirPlanesTSDB (FX-48, F34) drives the shipped
// metrics wiring: the configuration, each plane's TSDB client, the silo attach
// every command runs, the routed writer and PromQL upstream serve opens, and
// the batching ingest writer behind the Postgres lifecycle fence. The default
// TSDB is the real Prometheus (PROBECTL_PROM_URL); the eu plane's TSDB is a
// second one (PROBECTL_TEST_PROM_PLANE); the ap plane's TSDB is unreachable.
// It proves an eu tenant's series are written to, read from and erased from
// eu's TSDB and never reach the default one; a pooled tenant's stay on the
// default TSDB; ap's outage fails only ap's tenant in a shared ingest batch; a
// us tenant, whose plane accounts for no metrics, is refused; and the TSDB
// health probe names the plane that is down.
func TestPinnedTenantSeriesStayOnTheirPlanesTSDB(t *testing.T) {
	defaultURL := strings.TrimRight(os.Getenv("PROBECTL_PROM_URL"), "/")
	planeURL := strings.TrimRight(os.Getenv("PROBECTL_TEST_PROM_PLANE"), "/")
	if defaultURL == "" || planeURL == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_PROM_URL and PROBECTL_TEST_PROM_PLANE must name two Prometheus servers — the plane TSDB receipt needs a real TSDB per region")
	}
	db := setupBootstrapAdminDB(t)
	pool := db.Pool()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stamp := time.Now().UnixNano()
	mk := func(name, model, residency string) string {
		t.Helper()
		slug := fmt.Sprintf("planetsdb-%s-%d", name, stamp)
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO tenants (slug, name, isolation_model, residency) VALUES ($1, $1, $2, $3) RETURNING id::text`,
			slug, model, residency).Scan(&id); err != nil {
			t.Fatalf("tenant %s: %v", name, err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1::uuid`, id) })
		return id
	}
	eu, us, ap, pooled := mk("eu", "hybrid", "eu"), mk("us", "hybrid", "us"), mk("ap", "hybrid", "ap"), mk("pooled", "pooled", "")

	env := map[string]string{
		"PROBECTL_DATABASE_URL":     "postgres://probectl:test-only@localhost:5432/probectl?sslmode=require",
		"PROBECTL_SESSION_HMAC_KEY": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"PROBECTL_TSDB_MODE":        "prometheus",
		"PROBECTL_TSDB_URL":         defaultURL,
		"PROBECTL_DATAPLANES":       "eu=https://ch-eu:8443;us=https://ch-us:8443;ap=https://ch-ap:8443",
		// Named, never read: no ClickHouse is reached here.
		"PROBECTL_OTELSTORE_MODE":             "clickhouse",
		"PROBECTL_OTELSTORE_URL":              "https://clickhouse.example:8443",
		"PROBECTL_CLICKHOUSE_BASIC_AUTH_FILE": "/run/secrets/ch.json",
		"PROBECTL_DATAPLANE_BASIC_AUTH_FILES": "eu=/run/secrets/ch-eu.json;us=/run/secrets/ch-us.json;ap=/run/secrets/ch-ap.json",
		"PROBECTL_DATAPLANE_TSDB_URLS":        "eu=" + planeURL + ";ap=http://127.0.0.1:1",
		"PROBECTL_DATAPLANE_IN_REGION":        "eu=postgres,bus,objects;ap=postgres,bus,objects",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	log := logging.New(io.Discard, "error", "json")

	// What every command runs first, then what serve opens.
	if err := attachEETenancyRouter(cfg, pool, log); err != nil {
		t.Fatalf("attach: %v", err)
	}
	t.Cleanup(func() {
		tenancy.SetRouter(nil)
		bus.SetNamespaceRouter(nil)
		objectstore.SetTenantRouter(nil)
		tsdb.SetTenantRouter(nil)
		promapi.SetUpstreamRouter(nil)
	})
	writer, upstream, err := openTSDB(cfg, nil)
	if err != nil {
		t.Fatalf("open the TSDB: %v", err)
	}
	ingest, closeIngest := buildIngestWriter(cfg, writer)
	if closeIngest != nil {
		defer func() { _ = closeIngest() }()
	}
	ingest = tsdb.WithTenantWriteFence(ingest, tenancy.NewPostgresWriterFence(pool))

	run := fmt.Sprint(stamp)
	point := func(tenant string) tsdb.Series {
		return tsdb.Series{Metric: "probectl_residency_probe", Labels: map[string]string{tsdb.TenantLabel: tenant, "run": run},
			Value: 42, TimeMillis: time.Now().UnixMilli()}
	}
	// One shared ingest batch: eu, pooled and ap at once.
	errs := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, tenant := range []string{eu, pooled, ap} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := ingest.Write(ctx, []tsdb.Series{point(tenant)})
			mu.Lock()
			errs[tenant] = err
			mu.Unlock()
		}()
	}
	wg.Wait()
	if errs[eu] != nil || errs[pooled] != nil || errs[ap] == nil || !strings.Contains(errs[ap].Error(), "plane ap tsdb") {
		t.Fatalf("ingest results eu=%v pooled=%v ap=%v; want only ap's write to fail, naming its plane", errs[eu], errs[pooled], errs[ap])
	}
	t.Logf("receipt: one ingest batch, ap's TSDB down: eu and pooled stored, ap refused: %v", errs[ap])
	refused := writer.Write(ctx, []tsdb.Series{point(us)})
	if refused == nil || !strings.Contains(refused.Error(), "residency plane does not account for this store") {
		t.Fatalf("the us tenant's series were written: %v", refused)
	}
	t.Logf("receipt: the us tenant's series are refused: %v", refused)

	series := func(base, tenant string) int {
		t.Helper()
		q := fmt.Sprintf(`probectl_residency_probe{tenant_id=%q,run=%q}`, tenant, run)
		resp, err := http.Get(base + "/api/v1/query?query=" + url.QueryEscape(q))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Data struct {
				Result []json.RawMessage `json:"result"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return len(out.Data.Result)
	}
	deadline := time.Now().Add(30 * time.Second)
	for series(planeURL, eu) != 1 || series(defaultURL, pooled) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("series not visible: eu on eu's TSDB %d, pooled on the default %d", series(planeURL, eu), series(defaultURL, pooled))
		}
		time.Sleep(250 * time.Millisecond)
	}
	if series(defaultURL, eu) != 0 || series(planeURL, pooled) != 0 {
		t.Fatalf("a series crossed TSDBs: eu on default %d, pooled on eu %d", series(defaultURL, eu), series(planeURL, pooled))
	}
	t.Logf("receipt: eu's series on eu's TSDB %s only; pooled's on the default %s only", planeURL, defaultURL)

	// Reads: raw PromQL through the writer and selectors through the
	// upstream both reach eu's TSDB.
	samples, err := writer.(interface {
		InstantVector(context.Context, string) ([]tsdb.LabeledSample, error)
	}).InstantVector(ctx, fmt.Sprintf(`max by (tenant_id) (probectl_residency_probe{tenant_id=%q,run=%q})`, eu, run))
	if err != nil || len(samples) != 1 || samples[0].Value != 42 {
		t.Fatalf("eu's PromQL read = %v %v", samples, err)
	}
	result, err := upstream.QueryInstant(ctx, promapi.ForceTenant(promapi.Selector{Metric: "probectl_residency_probe",
		Matchers: []promapi.Matcher{{Name: "run", Op: "=", Value: run}}}, eu), time.Now())
	if err != nil || result.Status != http.StatusOK || !strings.Contains(string(result.Body), `"run":"`+run+`"`) {
		t.Fatalf("eu's selector read = %d %s %v", result.Status, result.Body, err)
	}
	t.Logf("receipt: eu's PromQL and selector reads answered by eu's TSDB: %d series", len(samples))

	// Erasure empties eu's TSDB.
	if _, err := writer.(interface {
		DeleteTenant(context.Context, string) (int, error)
	}).DeleteTenant(ctx, eu); err == nil || !strings.Contains(err.Error(), "plane ap tsdb") {
		t.Fatalf("erasure with ap's TSDB down = %v, want ap's failure reported", err)
	}
	if series(planeURL, eu) != 0 {
		t.Fatal("eu's series survived erasure on eu's TSDB")
	}
	t.Logf("receipt: erasing eu emptied eu's TSDB; ap's unreachable TSDB is reported, not skipped")

	probeCtx, probeCancel := context.WithTimeout(ctx, 10*time.Second)
	defer probeCancel()
	health := tsdbReachabilityProbe(upstream)(probeCtx)
	if health == nil || !strings.Contains(health.Error(), "plane ap tsdb: ") || strings.Contains(health.Error(), "plane eu") {
		t.Fatalf("TSDB health = %v, want only the ap plane named", health)
	}
	t.Logf("receipt: TSDB health with ap's TSDB down: %v", health)
}
