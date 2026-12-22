// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package promapi

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

var quantileEnd = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func quantileSelector(t *testing.T, tenant string) Selector {
	t.Helper()
	sel, err := ParseSelector("probectl_device_if_utilization")
	if err != nil {
		t.Fatal(err)
	}
	return ForceTenant(sel, tenant)
}

// The control plane's own metrics: each day is judged by itself, another tenant's
// samples count nowhere, and a day without samples has no point.
func TestDailyQuantileOfTheLocalStore(t *testing.T) {
	var snapshot []tsdb.Series
	add := func(tenant string, at time.Time, value float64) {
		snapshot = append(snapshot, tsdb.Series{Metric: "probectl_device_if_utilization", TimeMillis: at.UnixMilli(), Value: value,
			Labels: map[string]string{TenantLabel: tenant, "device": "10.0.0.1", "if_name": "wan"}})
	}
	for minute := range 101 { // 0 to 100, so that the 95th hundredth is 95
		add("red", quantileEnd.Add(-time.Duration(minute)*time.Minute), float64(minute))
		add("blue", quantileEnd.Add(-time.Duration(minute)*time.Minute), 9999)
	}
	add("red", quantileEnd.Add(-49*time.Hour), 7)
	add("red", quantileEnd.Add(-49*time.Hour-time.Minute), math.NaN())
	add("red", quantileEnd.AddDate(0, 0, -40), 1) // before the days asked for
	got, err := DailyQuantile(snapshot, quantileSelector(t, "red"), 0.95, quantileEnd, 4, 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	want := []Point{{TimeMillis: quantileEnd.AddDate(0, 0, -2).UnixMilli(), Value: 7}, {TimeMillis: quantileEnd.UnixMilli(), Value: 95}}
	if fmt.Sprint(got[0].Points) != fmt.Sprint(want) {
		t.Fatalf("points = %v, want %v", got[0].Points, want)
	}
}

func TestDailyQuantileAsksPrometheusForTheTenantAlone(t *testing.T) {
	answer := `{"status":"success","data":{"resultType":"matrix","result":[
		{"metric":{"tenant_id":"red","device":"10.0.0.1","if_name":"wan"},"values":[[1798113600,"41.5"],[1798200000,"NaN"]]}]}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/api/v1/query_range" || q.Get("step") != "86400" ||
			q.Get("query") != `quantile_over_time(0.95, probectl_device_if_utilization{tenant_id="red"}[1d])` {
			t.Errorf("asked %s %v", r.URL.Path, q)
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	upstream := NewUpstreamWithClient(server.URL, server.Client())
	ask := func() ([]ResultSeries, error) {
		return upstream.DailyQuantile(context.Background(), quantileSelector(t, "red"), 0.95, quantileEnd, 28)
	}
	got, err := ask()
	if err != nil || len(got) != 1 || len(got[0].Points) != 1 || got[0].Points[0].Value != 41.5 || got[0].Labels["if_name"] != "wan" {
		t.Fatalf("got %+v, %v", got, err)
	}
	// A store that answers for somebody else is not believed.
	answer = strings.Replace(answer, `"tenant_id":"red"`, `"tenant_id":"blue"`, 1)
	if got, err := ask(); err == nil {
		t.Fatalf("another tenant's series was taken: %+v", got)
	}
	answer = `{"status":"error"}`
	if _, err := ask(); err == nil {
		t.Fatal("an error counted as an answer")
	}
	// A query without a tenant never leaves.
	sel, _ := ParseSelector("probectl_device_if_utilization")
	if _, err := upstream.DailyQuantile(context.Background(), sel, 0.95, quantileEnd, 28); err == nil {
		t.Fatal("an unscoped query was sent")
	}
	for _, bad := range []struct {
		q    float64
		days int
	}{{1.5, 28}, {0.95, 0}, {0.95, 1000}} {
		if _, err := upstream.DailyQuantile(context.Background(), quantileSelector(t, "red"), bad.q, quantileEnd, bad.days); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}
