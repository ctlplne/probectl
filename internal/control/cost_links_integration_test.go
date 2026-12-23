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
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Two tenants poll a router at the same private address. Each prices its own link and sees
// its own rate, and the audit stream does not repeat a price.
func TestALinksCostComesFromItsOwnTenantsPolledRate(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	metrics := tsdb.NewMemory()
	f.server.WithTSDB(metrics)
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	red, blue := f.tenants[0], f.tenants[1]
	call := func(tenant, method, path string, body any, want int, into any) {
		t.Helper()
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], method, path, body, want)
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatal(err)
			}
		}
	}
	call(red, http.MethodGet, "/v1/cost/links", nil, http.StatusForbidden, nil) // prices are not for everybody
	for _, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{permFlowAgreementsRead, permFlowAgreementsWrite} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			return nil
		})
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	month := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	// poll writes a rate every minute for a number of five-minute steps before end.
	poll := func(tenant, ifName, direction string, end time.Time, mbps ...float64) {
		t.Helper()
		for i, rate := range mbps {
			for minute := range 5 {
				at := end.Add(-time.Duration(len(mbps)-i) * 5 * time.Minute).Add(time.Duration(minute)*time.Minute + time.Second)
				if err := metrics.Write(t.Context(), []tsdb.Series{{Metric: "probectl_device_if_" + direction + "_bits_per_second", Value: rate * 1e6, TimeMillis: at.UnixMilli(),
					Labels: map[string]string{"tenant_id": tenant, "device": "10.0.0.1", "device_name": "edge", "if_name": ifName, "if_index": "1"}}}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	end := now
	poll(red, "xe-0/0/1", "in", end, 100, 300, 200)
	poll(red, "xe-0/0/1", "out", end, 50, 50, 50)
	poll(red, "xe-0/0/2", "in", end, 900, 900)
	poll(blue, "xe-0/0/1", "in", end, 7, 7)
	poll(red, "xe-0/0/1", "out", month, 400, 400) // the end of last month

	body := map[string]any{"name": "Transit A", "device": "10.0.0.1", "if_name": "xe-0/0/1", "price_per_mbps": 0.5, "commit_mbps": 1000, "monthly_fee": 100, "currency": "eur"}
	var made costLinkView
	call(red, http.MethodPost, "/v1/cost/links", body, http.StatusCreated, &made)
	call(red, http.MethodPost, "/v1/cost/links", body, http.StatusConflict, nil)
	call(blue, http.MethodPost, "/v1/cost/links", map[string]any{"name": "Transit A", "device": "10.0.0.1", "if_name": "xe-0/0/1", "price_per_mbps": 2}, http.StatusCreated, nil)
	for _, bad := range []map[string]any{{"name": "x", "device": "10.0.0.1", "price_per_mbps": 1}, {"name": "", "device": "d", "if_name": "i", "price_per_mbps": 1},
		{"name": "x", "device": "d", "if_name": "i", "price_per_mbps": -1}, {"name": "x", "device": "d", "if_name": "i", "price_per_mbps": 1, "currency": "euro"}} {
		call(red, http.MethodPost, "/v1/cost/links", bad, http.StatusUnprocessableEntity, nil)
	}
	list := func(tenant string) costLinkView {
		t.Helper()
		var got struct {
			Items   []costLinkView
			Running bool `json:"metrics_running"`
		}
		call(tenant, http.MethodGet, "/v1/cost/links", nil, http.StatusOK, &got)
		if len(got.Items) != 1 || !got.Running {
			t.Fatalf("a tenant sees %+v, want its own link", got)
		}
		views := []costLinkView{{CostLink: got.Items[0].CostLink}}
		if _, err := f.server.priceLinks(t.Context(), tenant, views, now); err != nil { // on a day that stays the same
			t.Fatal(err)
		}
		return views[0]
	}
	mine := list(red)
	// The 95th percentile of the averages 100, 300 and 200 lies nine tenths of the way
	// from 200 to 300.
	if m := mine.ThisMonth; m == nil || math.Abs(m.UsedMbps-290) > 0.01 || m.BilledMbps != 1000 || m.Cost != 600 || m.Direction != "in" ||
		math.Abs(m.PerMbps-600.0/290) > 0.01 || m.MeasuredShare <= 0 || m.MeasuredShare > 1 || mine.Currency != "EUR" || mine.DeviceName != "edge" {
		t.Errorf("this month: %+v of %+v", m, mine)
	}
	if m := mine.LastMonth; m == nil || m.UsedMbps != 400 || m.Direction != "out" || !m.To.Equal(month) {
		t.Errorf("last month: %+v", m)
	}
	if theirs := list(blue); theirs.ThisMonth == nil || theirs.ThisMonth.UsedMbps != 7 || theirs.ThisMonth.Cost != 14 || theirs.LastMonth != nil || theirs.Currency != "USD" {
		t.Errorf("the other tenant sees %+v", theirs)
	}
	call(blue, http.MethodPut, "/v1/cost/links/"+made.ID, body, http.StatusNotFound, nil)
	call(blue, http.MethodDelete, "/v1/cost/links/"+made.ID, nil, http.StatusNotFound, nil)
	body["commit_mbps"] = 0
	call(red, http.MethodPut, "/v1/cost/links/"+made.ID, body, http.StatusOK, nil)
	if m := list(red).ThisMonth; m == nil || math.Abs(m.Cost-245) > 0.01 {
		t.Errorf("without a commit: %+v", m)
	}
	call(red, http.MethodDelete, "/v1/cost/links/"+made.ID, nil, http.StatusNoContent, nil)
	f.in(red, func(ctx context.Context, sc tenancy.Scope) error {
		var recorded, priced int
		err := sc.Q.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE data::text LIKE '%price%' OR data::text LIKE '%0.5%') FROM audit_events WHERE tenant_id = $1 AND action LIKE 'cost.link_%'`, red).Scan(&recorded, &priced)
		if recorded != 3 || priced != 0 {
			t.Errorf("%d changes in the audit stream, %d with a price; want 3 and none", recorded, priced)
		}
		return err
	})
}
