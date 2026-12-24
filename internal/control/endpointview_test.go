// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/endpoint"
	resultv1 "github.com/ctlplne/probectl/internal/gen/probectl/result/v1"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func endpointResult(tenant, agent, typ, target string, metrics map[string]float64, attrs map[string]string, at time.Time) *resultv1.Result {
	return &resultv1.Result{
		TenantId: tenant, AgentId: agent, CanaryType: typ, ServerAddress: target,
		Success: true, StartTimeUnixNano: at.UnixNano(), Metrics: metrics, Attributes: attrs,
	}
}

// TestEndpointViewEndToEnd: results published on the endpoint topic land in the
// snapshot store and serve through /v1/endpoints, tenant-scoped.
func TestEndpointViewEndToEnd(t *testing.T) {
	b := bus.NewMemory()
	store := endpoint.NewSnapshotStore(0)
	def := tenancy.DefaultTenantID.String()
	// INV-08: the view consumer now fails closed without a tenant binding, so
	// wire the registry binding the production path always supplies. Each tenant
	// enrolls its own agent; the test then proves each sees ONLY its own
	// endpoint (an agent is bound to exactly one tenant, so a forged pair can
	// never be both enrolled and cross-tenant).
	const tenant2 = "00000000-0000-0000-0000-000000000002"
	consumer := NewEndpointViewConsumer(b, store, nil).
		WithTenantBinding(endpointTestBinding{{def, "laptop-1"}: true, {tenant2, "secret-ep"}: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = consumer.Run(ctx) }()
	if !b.WaitForSubscribers(ctx, bus.EndpointResultsTopic, 1) {
		t.Fatal("the view consumer never subscribed")
	}

	at := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	publish := func(r *resultv1.Result) {
		value, err := proto.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Publish(ctx, bus.EndpointResultsTopic, []byte(r.GetTenantId()), value); err != nil {
			t.Fatal(err)
		}
	}
	publish(endpointResult(def, "laptop-1", "endpoint.attribution", "app.acme.example",
		map[string]float64{"confidence": 0.8, "slow": 1, "wifi_score": 0.9},
		map[string]string{"endpoint.cause": "wifi", "endpoint.summary": "weak RSSI"}, at))
	publish(endpointResult(def, "laptop-1", "endpoint.wifi", "HomeNet",
		map[string]float64{"rssi_dbm": -82, "associated": 1},
		map[string]string{"wifi.ssid": "HomeNet", "wifi.band": "2.4GHz"}, at))
	publish(endpointResult("00000000-0000-0000-0000-000000000002", "secret-ep", "endpoint.attribution", "x",
		map[string]float64{"slow": 0}, map[string]string{"endpoint.cause": "none"}, at))
	_ = b.Publish(ctx, bus.EndpointResultsTopic, []byte(def), []byte("garbage")) // dropped, never wedges

	srv := testServer(fakePinger{}).WithEndpointViews(store)
	deadline := time.Now().Add(2 * time.Second)
	for {
		rec := do(srv, http.MethodGet, "/v1/endpoints")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		var resp struct {
			CollectorRunning bool            `json:"collector_running"`
			Items            []endpoint.View `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Items) == 1 && resp.Items[0].WiFi != nil {
			v := resp.Items[0]
			if !resp.CollectorRunning || v.AgentID != "laptop-1" || v.Cause != "wifi" || !v.Slow {
				t.Fatalf("view = %+v", v)
			}
			if v.WiFi.Metrics["rssi_dbm"] != -82 || v.WiFi.Attributes["wifi.ssid"] != "HomeNet" {
				t.Fatalf("wifi = %+v", v.WiFi)
			}
			if strings.Contains(rec.Body.String(), "secret-ep") {
				t.Fatalf("CROSS-TENANT LEAK: %s", rec.Body.String())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("view never landed: %s", rec.Body.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The other tenant sees only its own endpoint.
	//
	// DPR-162: this used to query tenant 2 the instant tenant 1's view landed,
	// as if one consumer delivering meant both had. It does not — the two
	// results are separate bus messages — so the assertion fired intermittently
	// with "other-tenant view wrong: {...,"items":[]}", which reads like a
	// tenant-isolation failure and is the opposite: tenant 2 saw NOTHING, not
	// another tenant's data. Tenant 2 gets the same deadline tenant 1 got.
	var body2 string
	deadline2 := time.Now().Add(2 * time.Second)
	for {
		rec2 := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v1/endpoints", nil)
		req.Header.Set("X-Probectl-Tenant", "00000000-0000-0000-0000-000000000002")
		srv.Handler().ServeHTTP(rec2, req)
		body2 = rec2.Body.String()
		if strings.Contains(body2, "secret-ep") {
			break
		}
		if time.Now().After(deadline2) {
			t.Fatalf("the other tenant's own endpoint never landed: %s", body2)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The isolation assertion proper, kept separate from the arrival wait so a
	// leak and a slow consumer can never again be reported as the same thing.
	if strings.Contains(body2, "laptop-1") {
		t.Fatalf("CROSS-TENANT LEAK: the other tenant sees laptop-1: %s", body2)
	}

	// No store wired: honest empty response.
	bare := do(testServer(fakePinger{}), http.MethodGet, "/v1/endpoints")
	if bare.Code != http.StatusOK || !strings.Contains(bare.Body.String(), `"collector_running":false`) {
		t.Fatalf("bare = %d %s", bare.Code, bare.Body.String())
	}
}

func TestEndpointsRoutePerm(t *testing.T) {
	for _, rt := range testServer(fakePinger{}).apiRoutes() {
		if rt.Pattern == "/v1/endpoints" {
			if rt.Permission != permAgentRead {
				t.Fatalf("perm = %q, want agent.read", rt.Permission)
			}
			return
		}
	}
	t.Fatal("/v1/endpoints not registered")
}
