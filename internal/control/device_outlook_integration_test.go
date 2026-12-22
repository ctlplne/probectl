// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/testsupport"
)

type outlookAnswer struct {
	Items          []interfaceOutlook
	MetricsRunning bool    `json:"metrics_running"`
	Threshold      float64 `json:"threshold_percent"`
	KeptHours      float64 `json:"kept_hours"`
}

// TestInterfaceOutlookOfTwoTenants reads the same interface address of two tenants
// from a real Prometheus: each sees its own busy hours and nothing of the other's.
// The month-long trend is checked over the control plane's own store, because a
// Prometheus that has recent samples takes no old ones.
func TestInterfaceOutlookOfTwoTenants(t *testing.T) {
	base := os.Getenv("PROBECTL_PROM_URL")
	if base == "" {
		testsupport.SkipOrFatal(t, "set PROBECTL_PROM_URL to read an outlook from a real Prometheus")
	}
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	ctx := context.Background()
	now := time.Now()
	use := func(tenant string, at time.Time, percent float64) tsdb.Series {
		return tsdb.Series{Metric: "probectl_device_if_utilization", TimeMillis: at.UnixMilli(), Value: percent, Labels: map[string]string{
			"tenant_id": tenant, "agent_id": "c1", "device": "10.0.0.1", "device_name": "edge-1", "if_index": "3", "if_name": "wan"}}
	}
	readers := map[string]string{}
	ask := func(tenant, query string, want int) outlookAnswer {
		t.Helper()
		email := "reader@" + tenant + ".test"
		if readers[tenant] == "" {
			readers[tenant] = createUserWithPerms(t, db, tenant, email, nil, "metrics.read")
		}
		value, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenant, UserID: readers[tenant], Email: email, ExpiresAt: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/device/interface-outlook"+query, nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: value})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("outlook%s = %d %s, want %d", query, rec.Code, rec.Body, want)
		}
		var got outlookAnswer
		if want == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
		}
		return got
	}

	red, blue := freshTenant(t, db, "outlook-red"), freshTenant(t, db, "outlook-blue")
	metrics := tsdb.NewPrometheus(base)
	srv.WithTSDB(metrics).WithPromUpstream(promapi.NewUpstream(base))
	for minute := 9; minute >= 0; minute-- {
		at := now.Add(-time.Duration(minute) * time.Second)
		if err := metrics.Write(ctx, []tsdb.Series{use(red, at, 91), use(blue, at, 12)}); err != nil {
			t.Fatal(err)
		}
	}
	var got outlookAnswer
	for deadline := time.Now().Add(30 * time.Second); len(got.Items) == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
		got = ask(red, "", http.StatusOK)
	}
	if len(got.Items) != 1 || got.Items[0].State != device.OutlookReached || got.Items[0].BusyPercent != 91 || got.Items[0].DeviceName != "edge-1" || !got.MetricsRunning || got.Threshold != 80 || got.KeptHours != 0 {
		t.Fatalf("red's outlook = %+v", got)
	}
	if got := ask(blue, "", http.StatusOK); len(got.Items) != 1 || got.Items[0].State != device.OutlookYoung || got.Items[0].BusyPercent != 12 {
		t.Fatalf("blue's outlook = %+v", got)
	}

	// The same over a month, from the store the control plane keeps itself.
	green := freshTenant(t, db, "outlook-green")
	local := tsdb.NewMemoryWithLimits(40*24*time.Hour, 0)
	srv.WithTSDB(local)
	for day := 27; day >= 0; day-- {
		for hour := range 24 {
			at := now.Add(-time.Duration(day*24+hour)*time.Hour - time.Minute)
			if err := local.Write(ctx, []tsdb.Series{use(green, at, 70-float64(day)), use(blue, at, 5)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	got = ask(green, "?threshold=90", http.StatusOK)
	if len(got.Items) != 1 || got.Items[0].State != device.OutlookFilling || got.Items[0].Days != 28 || got.Items[0].ReachesAt == nil || got.KeptHours != 960 {
		t.Fatalf("green's month = %+v", got)
	}
	if in := got.Items[0].ReachesAt.Sub(now).Hours() / 24; in < 18 || in > 22 {
		t.Fatalf("a point a day from 70 passes 90 in 20 days, not in %.1f", in)
	}
	ask(red, "?threshold=0.5", http.StatusBadRequest)
}
