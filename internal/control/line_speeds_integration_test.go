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
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/device"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestALineFillsUpByItsOwnSpeed: a line of 20 Mbps on a port of 10 Gbps read as empty for a month. Once somebody
// says its speed, the same month says when it is full, and the neighbor's port with the same address stays a port.
func TestALineFillsUpByItsOwnSpeed(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	now := time.Now()
	kept := tsdb.NewMemoryWithLimits(40*24*time.Hour, 0)
	f.server.WithTSDB(kept)
	red, blue := f.tenants[0], f.tenants[1]
	for day := 27; day >= 0; day-- {
		for hour := range 24 {
			at, mbps := now.Add(-time.Duration(day*24+hour)*time.Hour-time.Minute), 14-0.2*float64(day) // a point of its 20 Mbps a day
			for _, tenant := range f.tenants {
				for metric, value := range map[string]float64{"if_in_bits_per_second": 1e6, "if_out_bits_per_second": mbps * 1e6, "if_utilization": mbps / 10_000 * 100} {
					if err := kept.Write(t.Context(), []tsdb.Series{{Metric: "probectl_device_" + metric, TimeMillis: at.UnixMilli(), Value: value, Labels: map[string]string{
						"tenant_id": tenant, "device": "10.0.0.1", "device_name": "r-b", "if_index": "6", "if_name": "isp-a"}}}); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	for _, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			for _, permission := range []string{"metrics.read", permFlowAgreementsRead, permFlowAgreementsWrite} {
				if err := (store.Roles{}).AddPermission(ctx, sc, f.roles[tenant], permission); err != nil {
					return err
				}
			}
			return nil
		})
	}
	socket := httptest.NewTLSServer(f.server.Handler())
	t.Cleanup(socket.Close)
	ask := func(tenant, method, path string, body any, want int, into any) {
		t.Helper()
		raw := callSeasonalAPI(t, socket, f.tokens[tenant], method, path, body, want)
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatal(err)
			}
		}
	}
	outlook := func(tenant string) interfaceOutlook {
		t.Helper()
		var got outlookAnswer
		ask(tenant, http.MethodGet, "/v1/device/interface-outlook?threshold=90", nil, http.StatusOK, &got)
		if len(got.Items) != 1 {
			t.Fatalf("%+v", got)
		}
		return got.Items[0]
	}
	if before := outlook(red); before.State != device.OutlookSteady || before.BusyPercent > 0.2 {
		t.Fatalf("a port of 10 Gbps that carries 14 Mbps: %+v", before)
	}
	ask(red, http.MethodPost, "/v1/cost/links", json.RawMessage(`{"name":"Office B","device":"10.0.0.1","if_name":"isp-a","if_index":"6","speed_mbps":-1}`), http.StatusUnprocessableEntity, nil)
	var link struct {
		ID        string
		SpeedMbps float64 `json:"speed_mbps"`
	}
	ask(red, http.MethodPost, "/v1/cost/links", json.RawMessage(`{"name":"Office B","device":"10.0.0.1","if_name":"isp-a","if_index":"6","speed_mbps":20}`), http.StatusCreated, &link)
	if link.SpeedMbps != 20 {
		t.Fatalf("the line was saved as %+v", link)
	}
	after := outlook(red)
	if after.State != device.OutlookFilling || math.Abs(after.BusyPercent-70) > 1 || after.ReachesAt == nil || after.ReachesAt.Sub(now).Hours()/24 < 17 || after.ReachesAt.Sub(now).Hours()/24 > 23 {
		t.Fatalf("70 percent and a point more each day: %+v", after)
	}
	if neighbor := outlook(blue); neighbor.BusyPercent > 0.2 {
		t.Fatalf("the neighbor's port goes by red's line: %+v", neighbor)
	}
	lines := NewLineSpeeds(f.pool, slog.New(slog.DiscardHandler))
	if of := lines.SpeedOf(t.Context(), red, "10.0.0.1", "isp-a", "6"); of != 20 {
		t.Errorf("red's line has %v Mbps", of)
	}
	if of := lines.SpeedOf(t.Context(), blue, "10.0.0.1", "isp-a", "6"); of != 0 {
		t.Errorf("blue's line has %v Mbps", of)
	}
	ask(red, http.MethodPut, "/v1/cost/links/"+link.ID, json.RawMessage(`{"name":"Office B","device":"10.0.0.1","if_name":"isp-a","if_index":"6","price_per_mbps":2}`), http.StatusOK, nil)
	if again := outlook(red); again.BusyPercent > 0.2 {
		t.Fatalf("without a speed of its own the line has that of the port: %+v", again)
	}
}
