// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package tsdb_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"

	"time"

	"github.com/ctlplne/probectl/internal/testsupport"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// TestPrometheusRemoteWrite proves the remote-write path against a real
// Prometheus (started with --web.enable-remote-write-receiver). Set
// PROBECTL_PROM_URL (e.g. http://localhost:9090); the test skips when it is unset.
func TestPrometheusRemoteWrite(t *testing.T) {
	base := os.Getenv("PROBECTL_PROM_URL")
	if base == "" {
		testsupport.SkipOrFatal(t, "set PROBECTL_PROM_URL to run the Prometheus remote-write test")
	}

	w := tsdb.NewPrometheus(base)
	want := float64(time.Now().UnixNano() % 1000) // a recognizable integer value
	labels := map[string]string{"tenant_id": "t-itest", "agent_id": "a1", "canary_type": "noop"}
	if err := w.Write(context.Background(), []tsdb.Series{
		{Metric: "probectl_probe_success", Labels: labels, Value: want, TimeMillis: time.Now().UnixMilli()},
	}); err != nil {
		t.Fatalf("remote-write: %v", err)
	}

	q := base + "/api/v1/query?query=" + url.QueryEscape(`probectl_probe_success{tenant_id="t-itest"}`)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if prometheusHasSample(q, want) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("sample %v not visible in Prometheus within timeout", want)
}

// The deletion is checked over the whole history. The check used to look back
// five minutes, so series of a tenant that had stopped sending could be left
// behind and still be reported as gone.
func TestPrometheusDeletesOneTenantsOldSeries(t *testing.T) {
	base := os.Getenv("PROBECTL_PROM_URL")
	if base == "" {
		testsupport.SkipOrFatal(t, "set PROBECTL_PROM_URL to run the Prometheus deletion test")
	}
	w := tsdb.NewPrometheus(base)
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	gone, kept := "t-gone-"+stamp, "t-kept-"+stamp
	old := time.Now().Add(-30 * time.Minute)
	for _, tenant := range []string{gone, kept} {
		if err := w.Write(t.Context(), []tsdb.Series{{Metric: "probectl_probe_success",
			Labels: map[string]string{"tenant_id": tenant, "agent_id": "a1"}, Value: 1, TimeMillis: old.UnixMilli()}}); err != nil {
			t.Fatal(err)
		}
	}
	held := func(tenant string) bool {
		return prometheusHasSample(base+"/api/v1/query?time="+strconv.FormatInt(old.Unix()+1, 10)+
			"&query="+url.QueryEscape(`probectl_probe_success{tenant_id="`+tenant+`"}`), 1)
	}
	if !held(gone) || !held(kept) {
		t.Fatal("the old samples were not stored")
	}
	if _, err := w.DeleteTenant(t.Context(), gone); err != nil {
		t.Fatalf("delete one tenant's series: %v", err)
	}
	if held(gone) || !held(kept) {
		t.Fatalf("after the delete, the erased tenant's sample is there: %v; the other's: %v", held(gone), held(kept))
	}
	// Nothing is left, so asking again finds nothing and says so.
	if _, err := w.DeleteTenant(t.Context(), gone); err != nil {
		t.Fatalf("delete again: %v", err)
	}
}

func prometheusHasSample(q string, want float64) bool {
	resp, err := http.Get(q) //nolint:gosec // localhost test query against a known URL
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	var out struct {
		Data struct {
			Result []struct {
				Value [2]any `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false
	}
	for _, r := range out.Data.Result {
		s, ok := r.Value[1].(string)
		if !ok {
			continue
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && f == want {
			return true
		}
	}
	return false
}
