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
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// G1 (blind test): a test's path reads from the control plane by default and
// from one of the tenant's agents by vantage; the vantages list names only the
// tenant's own agents that run the test, and another tenant's agent is not
// found.
func TestPathReadsByVantageStayInTheTenant(t *testing.T) {
	latest := NewLatestResults(100)
	srv, db := setupAPIServerWithLatest(t, latest)
	ctx := context.Background()
	var tenants, testIDs, agents []string
	for i := range 2 {
		tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("vantage-%d-%d", i, time.Now().UnixNano()), "Vantage")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tn.ID)
		agentID := uuid(t)
		agents = append(agents, agentID)
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "shop", Type: "http", Target: "https://shop.example/",
				IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true})
			if err != nil {
				return err
			}
			testIDs = append(testIDs, test.ID)
			_, err = (store.Agents{}).Register(ctx, sc, agentID, fmt.Sprintf("edge-%d", i), "host", "1.0.0",
				"spiffe://probectl/tenant/"+tn.ID+"/agent/"+agentID, []string{"http"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		latest.Record(tn.ID, ResultView{AgentID: agentID, Type: "http", Target: "https://shop.example/",
			Success: true, ObservedAt: time.Now(), Attributes: map[string]string{otel.AttrTestID: testIDs[i]}})
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, tenants)
	})
	hop := func(ip string) []path.Hop {
		return []path.Hop{{TTL: 1, Nodes: []path.HopNode{{IP: ip, Sent: 3, Received: 3}}}}
	}
	ownVantage := path.AgentVantage(agents[0])
	if err := srv.PathStore().Save(ctx, tenants[0], &path.Path{Target: "shop.example", Hops: hop("198.51.100.1")}); err != nil {
		t.Fatal(err)
	}
	if err := srv.PathStore().Save(ctx, tenants[0], &path.Path{Target: path.VantageKey("shop.example", ownVantage), Vantage: ownVantage, Hops: hop("10.9.9.9")}); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	read := func(tenant, query string) (int, path.Path) {
		rec := apiReq(t, h, http.MethodGet, "/v1/tests/"+testIDs[0]+"/path"+query, tenant, nil)
		var p path.Path
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		return rec.Code, p
	}
	if code, p := read(tenants[0], ""); code != http.StatusOK || p.Vantage != path.VantageControlPlane || p.Hops[0].Nodes[0].IP != "198.51.100.1" || p.Target != "shop.example" {
		t.Fatalf("default read = %d %+v, want the control plane's round", code, p)
	}
	if code, p := read(tenants[0], "?vantage="+ownVantage); code != http.StatusOK || p.Vantage != ownVantage || p.Hops[0].Nodes[0].IP != "10.9.9.9" || p.Target != "shop.example" {
		t.Fatalf("agent read = %d %+v, want the agent's round with the bare host", code, p)
	}
	if code, _ := read(tenants[0], "?vantage="+path.AgentVantage(agents[1])); code != http.StatusNotFound {
		t.Fatalf("another tenant's agent vantage = %d, want 404", code)
	}
	if code, _ := read(tenants[0], "?vantage=agent:not-a-uuid"); code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed vantage = %d, want 422", code)
	}
	if rec := apiReq(t, h, http.MethodGet, "/v1/tests/"+testIDs[0]+"/path/history?vantage="+ownVantage, tenants[0], nil); rec.Code != http.StatusOK {
		t.Fatalf("agent history = %d %s", rec.Code, rec.Body)
	}
	rec := apiReq(t, h, http.MethodGet, "/v1/tests/"+testIDs[0]+"/path/vantages", tenants[0], nil)
	var list struct {
		Items []pathVantage `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK || len(list.Items) != 2 ||
		list.Items[0].Vantage != path.VantageControlPlane || list.Items[1].Vantage != ownVantage || list.Items[1].AgentName != "edge-0" {
		t.Fatalf("vantages = %d %s", rec.Code, rec.Body)
	}
	for _, v := range list.Items {
		if v.HasPath == nil || !*v.HasPath || v.LatestAt == nil {
			t.Fatalf("%s traced a path, but the list says %+v", v.Label, v)
		}
	}
	assertNewTestHasNoPathYet(t, h, tenants[0])
	assertPathOverlayStaysInTheTenant(t, srv, tenants, testIDs, ownVantage)
}

type overlayReply struct {
	Target string `json:"target"`
	Items  []struct {
		Vantage   string    `json:"vantage"`
		AgentName string    `json:"agent_name"`
		RoundID   string    `json:"round_id"`
		Path      path.Path `json:"path"`
	} `json:"items"`
}

// The overlay reads every vantage of a test at once and still only the
// caller's: its own control plane and agents, never another tenant's rounds,
// and no read of another tenant's test.
func assertPathOverlayStaysInTheTenant(t *testing.T, srv *Server, tenants, testIDs []string, ownVantage string) {
	t.Helper()
	h := srv.Handler()
	overlay := func(tenant, testID, query string) (int, overlayReply) {
		rec := apiReq(t, h, http.MethodGet, "/v1/tests/"+testID+"/path/overlay"+query, tenant, nil)
		var reply overlayReply
		_ = json.Unmarshal(rec.Body.Bytes(), &reply)
		return rec.Code, reply
	}
	code, reply := overlay(tenants[0], testIDs[0], "")
	if code != http.StatusOK || reply.Target != "shop.example" || len(reply.Items) != 2 ||
		reply.Items[0].Vantage != path.VantageControlPlane || reply.Items[0].Path.Hops[0].Nodes[0].IP != "198.51.100.1" ||
		reply.Items[1].Vantage != ownVantage || reply.Items[1].AgentName != "edge-0" ||
		reply.Items[1].Path.Vantage != ownVantage || reply.Items[1].Path.Target != "shop.example" ||
		reply.Items[1].Path.Hops[0].Nodes[0].IP != "10.9.9.9" || reply.Items[0].RoundID == "" {
		t.Fatalf("overlay = %d %+v, want the control plane's and the tenant's own agent's rounds", code, reply)
	}
	if code, reply := overlay(tenants[1], testIDs[1], ""); code != http.StatusOK || len(reply.Items) != 0 {
		t.Fatalf("another tenant's overlay = %d %+v, want no rounds", code, reply)
	}
	if code, _ := overlay(tenants[1], testIDs[0], ""); code != http.StatusNotFound {
		t.Fatalf("overlay of another tenant's test = %d, want 404", code)
	}
	if code, _ := overlay(tenants[0], testIDs[0], "?at=yesterday"); code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed at = %d, want 422", code)
	}

	// at picks each vantage's newest round at or before it.
	before := time.Now().UTC()
	time.Sleep(20 * time.Millisecond)
	newer := &path.Path{Target: "shop.example", Hops: []path.Hop{{TTL: 1, Nodes: []path.HopNode{{IP: "198.51.100.2", Sent: 3, Received: 3}}}}}
	if err := srv.PathStore().Save(context.Background(), tenants[0], newer); err != nil {
		t.Fatal(err)
	}
	if _, reply := overlay(tenants[0], testIDs[0], ""); len(reply.Items) != 2 || reply.Items[0].Path.Hops[0].Nodes[0].IP != "198.51.100.2" {
		t.Fatalf("latest overlay = %+v, want the newer control-plane round", reply)
	}
	if _, reply := overlay(tenants[0], testIDs[0], "?at="+before.Format(time.RFC3339Nano)); len(reply.Items) != 2 || reply.Items[0].Path.Hops[0].Nodes[0].IP != "198.51.100.1" {
		t.Fatalf("overlay at %s = %+v, want the earlier control-plane round", before, reply)
	}
}

// DPR-1105: a new test has no path, and its vantage list says so, so a reader
// need not ask for one and collect a 404.
func assertNewTestHasNoPathYet(t *testing.T, h http.Handler, tenant string) {
	t.Helper()
	created := apiReq(t, h, http.MethodPost, "/v1/tests", tenant, map[string]any{"name": "new", "type": "icmp", "target": "192.0.2.77"})
	var test struct {
		ID string `json:"id"`
	}
	mustJSON(t, created, &test)
	rec := apiReq(t, h, http.MethodGet, "/v1/tests/"+test.ID+"/path/vantages", tenant, nil)
	var list struct {
		Items []pathVantage `json:"items"`
	}
	mustJSON(t, rec, &list)
	if len(list.Items) != 1 || list.Items[0].HasPath == nil || *list.Items[0].HasPath || list.Items[0].LatestAt != nil {
		t.Fatalf("a new test's vantages = %s", rec.Body)
	}
}
