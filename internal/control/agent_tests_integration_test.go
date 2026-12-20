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
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
	"github.com/ctlplne/probectl/internal/testsync"
)

// Agent-to-agent tests stay inside the tenant at the storage layer: a test may
// name only the tenant's own agents, and the signed bundle resolves only the
// tenant's own agents' addresses, even for a test row planted past the API's
// check. Both directions of a two-way test read back through the path API.
func TestAgentTestsStayInTheTenant(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, NewLatestResults(100))
	ctx := context.Background()
	pool := db.Pool()
	var tenants []string
	agents := map[string][]string{} // tenant -> agent ids
	for i := range 2 {
		tn, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("a2a-tests-%d-%d", i, time.Now().UnixNano()), "A2A tests")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tn.ID)
		for j, addr := range []string{fmt.Sprintf("198.51.100.%d", 10+i), fmt.Sprintf("203.0.113.%d", 20+i), ""} {
			id := uuid(t)
			agents[tn.ID] = append(agents[tn.ID], id)
			inTenantT(t, pool, tn.ID, func(ctx context.Context, sc tenancy.Scope) error {
				if _, err := (store.Agents{}).Register(ctx, sc, id, fmt.Sprintf("site-%d-%d", i, j), "host", "1.0.0",
					"spiffe://probectl/tenant/"+tn.ID+"/agent/"+id, []string{"icmp"}); err != nil {
					return err
				}
				return (store.Agents{}).SetAdvertiseAddress(ctx, sc, id, addr)
			})
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, tenants)
	})
	own, other := tenants[0], tenants[1]
	source, target, spare := agents[own][0], agents[own][1], agents[own][2]
	foreign := agents[other][1]
	h := srv.Handler()
	create := func(target, sources, direction string) (int, string) {
		params := map[string]string{testspec.SourceAgentsParam: sources}
		if direction != "" {
			params[testspec.DirectionParam] = direction
		}
		rec := apiReq(t, h, http.MethodPost, "/v1/tests", own, map[string]any{
			"name": "branch to datacenter", "type": testspec.AgentType, "target": target, "params": params,
		})
		return rec.Code, rec.Body.String()
	}

	// Another tenant's agent is unknown here, as target or as source.
	if code, body := create(foreign, source, ""); code != http.StatusUnprocessableEntity || !strings.Contains(body, "not an agent of this tenant") {
		t.Fatalf("an agent test toward another tenant's agent = %d %s, want 422", code, body)
	}
	if code, body := create(target, foreign, ""); code != http.StatusUnprocessableEntity {
		t.Fatalf("an agent test from another tenant's agent = %d %s, want 422", code, body)
	}
	code, body := create(target, source, testspec.DirectionBoth)
	if code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, body)
	}
	var created struct {
		ID     string         `json:"id"`
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	if created.Config["canary"] != nil {
		t.Fatalf("receipt config = %v, want no hand-config hint for an agent test", created.Config)
	}

	// An address change reaches the bundle: it moves the version when an agent
	// test names the agent, and only then.
	version := func() uint64 {
		var v uint64
		inTenantT(t, pool, own, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			v, err = (store.TestSets{}).Version(ctx, sc)
			return err
		})
		return v
	}
	setAddr := func(id, addr string) {
		inTenantT(t, pool, own, func(ctx context.Context, sc tenancy.Scope) error {
			return (store.Agents{}).SetAdvertiseAddress(ctx, sc, id, addr)
		})
	}
	before := version()
	setAddr(target, "203.0.113.20") // unchanged
	setAddr(spare, "192.0.2.40")    // named by no agent test
	if v := version(); v != before {
		t.Fatalf("version moved %d -> %d for an unchanged or unnamed agent", before, v)
	}
	setAddr(target, "203.0.113.21")
	if v := version(); v != before+1 {
		t.Fatalf("version = %d, want %d after the target's address changed", v, before+1)
	}

	// A test row planted past the API names the other tenant's agent: the
	// bundle still resolves only this tenant's agents.
	inTenantT(t, pool, own, func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO tests (tenant_id, name, type, target, interval_seconds, timeout_seconds, params, enabled)
			VALUES ($1, 'planted', $2, $3, 60, 3, $4::jsonb, true)`, own, testspec.AgentType, foreign,
			fmt.Sprintf(`{%q: %q}`, testspec.SourceAgentsParam, source))
		return err
	})
	priv, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	src, err := testsync.NewSource(pool, priv)
	if err != nil {
		t.Fatal(err)
	}
	_, signed, err := src.Bundle(ctx, own)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := testsync.Verify(signed, pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Peers) != 2 || bundle.Peers[source] != "198.51.100.10" || bundle.Peers[target] != "203.0.113.21" {
		t.Fatalf("bundle peers = %v, want exactly this tenant's two named agents", bundle.Peers)
	}
	if _, leaked := bundle.Peers[foreign]; leaked {
		t.Fatal("the bundle resolved another tenant's agent")
	}

	// Both directions read back through the path API.
	for agentID, toward := range map[string]string{source: "203.0.113.21", target: "198.51.100.10"} {
		round := &path.Path{Target: path.VantageKey(target, path.AgentVantage(agentID)), Vantage: path.AgentVantage(agentID),
			TargetIP: toward, Hops: []path.Hop{{TTL: 1, Nodes: []path.HopNode{{IP: toward, Sent: 3, Received: 3}}}}}
		if err := srv.PathStore().Save(ctx, own, round); err != nil {
			t.Fatal(err)
		}
	}
	base := "/v1/tests/" + created.ID + "/path"
	var vantages struct {
		Items []pathVantage `json:"items"`
	}
	rec := apiReq(t, h, http.MethodGet, base+"/vantages", own, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &vantages); err != nil || len(vantages.Items) != 2 ||
		vantages.Items[0].AgentID != source || vantages.Items[0].Direction != testspec.Forward || vantages.Items[0].PeerAgentID != target ||
		vantages.Items[1].AgentID != target || vantages.Items[1].Direction != testspec.Reverse || vantages.Items[1].PeerAgentName != "site-0-0" {
		t.Fatalf("vantages = %d %s, want the source forward and the target reverse, and no control plane", rec.Code, rec.Body)
	}
	overlay := func(query string) (int, []pathOverlayItem) {
		rec := apiReq(t, h, http.MethodGet, base+"/overlay"+query, own, nil)
		var reply struct {
			Items []pathOverlayItem `json:"items"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &reply)
		return rec.Code, reply.Items
	}
	if code, items := overlay(""); code != http.StatusOK || len(items) != 2 {
		t.Fatalf("overlay = %d %v, want both directions", code, items)
	}
	if code, items := overlay("?direction=reverse"); code != http.StatusOK || len(items) != 1 ||
		items[0].AgentID != target || items[0].Path.TargetIP != "198.51.100.10" {
		t.Fatalf("reverse overlay = %d %+v, want the target's round toward the source", code, items)
	}
	if code, _ := overlay("?direction=sideways"); code != http.StatusUnprocessableEntity {
		t.Fatalf("a malformed direction = %d, want 422", code)
	}
	var latest path.Path
	rec = apiReq(t, h, http.MethodGet, base, own, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &latest); err != nil || rec.Code != http.StatusOK || latest.Vantage != path.AgentVantage(source) {
		t.Fatalf("default path read = %d %s, want the source agent's round", rec.Code, rec.Body)
	}
	if rec := apiReq(t, h, http.MethodPost, base, own, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a control-plane discovery of an agent test = %d %s, want 400", rec.Code, rec.Body)
	}
	if rec := apiReq(t, h, http.MethodGet, base+"/overlay", other, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("another tenant's read of the overlay = %d, want 404", rec.Code)
	}
}

func inTenantT(t *testing.T, pool *pgxpool.Pool, tenant string, fn func(context.Context, tenancy.Scope) error) {
	t.Helper()
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(tenant)), pool, fn); err != nil {
		t.Fatal(err)
	}
}
