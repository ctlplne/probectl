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
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// An assistant over MCP was told that there is no path to the shop and no routing event today, while the console showed
// fifty rounds of the path and a hijack (DPR-1431). The neighbor's path to the same host stays with the neighbor.
func TestAnOutsideAssistantSeesThePathsAndRoutesOfTheConsole(t *testing.T) {
	f := newRoleExplanationAPIFixture(t)
	paths, results := pathstore.NewMemory(), NewLatestResults(0)
	f.server.latestResults = results
	backend := mcpBackend{owner: f.server, pool: f.pool, pathStore: paths, engine: ai.NewEngine(ai.WithEvents(changeEventsSource{pool: f.pool, owner: f.server}))}
	agents := []string{"0b000000-0000-4000-8000-0000000000a1", "0b000000-0000-4000-8000-0000000000b1"}
	for i, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "Shop", Type: "http", Target: "https://shop.corp.example/checkout", IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
			if err != nil {
				return err
			}
			if _, err := (store.Agents{}).Register(ctx, sc, agents[i], "probe-a", "probe-a", "v1", "spiffe://probectl/tenant/"+tenant+"/agent/"+agents[i], []string{"http"}); err != nil {
				return err
			}
			results.Record(tenant, ResultView{AgentID: agents[i], Type: "http", Target: test.Target, Success: true, ObservedAt: time.Now(), Attributes: map[string]string{otel.AttrTestID: test.ID}})
			return paths.Save(ctx, tenant, &path.Path{Target: path.VantageKey("shop.corp.example", path.AgentVantage(agents[i])), Mode: "icmp", DestinationReached: true,
				Hops: []path.Hop{{TTL: 1, Nodes: []path.HopNode{{IP: []string{"10.21.0.1", "10.99.0.1"}[i], Sent: 3, Received: 3}}}}})
		})
		if _, err := BuildCorrelator(f.pool, 5*time.Minute, f.server.log).Ingest(t.Context(), incident.Signal{TenantID: tenant, Plane: "bgp", Kind: "bgp.possible_hijack", Severity: incident.SeverityCritical,
			Title: []string{"AS64666 announces your network", "the neighbor's hijack"}[i], Target: "198.51.100.0/24", Prefix: "198.51.100.0/24", OccurredAt: time.Now().Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	for i, tenant := range f.tenants {
		p := &auth.Principal{TenantID: tenant, UserID: f.users[tenant], Permissions: map[string]bool{"test.read": true, "events.read": true, "ai.query": true, "change.read": true}}
		hop, foreign := []string{"10.21.0.1", "10.99.0.1"}[i], []string{"10.99.0.1", "10.21.0.1"}[i]
		for _, target := range []string{"https://shop.corp.example/", "shop.corp.example", "Shop"} {
			got, err := backend.GetPath(t.Context(), p, target, "")
			if err != nil || !got.Found || got.From != "probe-a" || len(got.Hops) != 1 || got.Hops[0].Nodes[0].IP != hop || got.ObservedAt.IsZero() {
				t.Errorf("the path to %s: %+v, %v", target, got, err)
			}
		}
		if got, err := backend.GetPath(t.Context(), p, "Shop", "control plane"); err != nil || got.Found || len(got.Others) != 1 || got.Others[0].From != "probe-a" {
			t.Errorf("the path from the control plane: %+v, %v, want none, and that probe-a has one", got, err)
		}
		if got, err := backend.GetPath(t.Context(), p, "elsewhere.example", ""); err != nil || got.Found {
			t.Errorf("a path to elsewhere: %+v, %v", got, err)
		}
		events, err := backend.GetBGPEvents(t.Context(), p, "", 0)
		said, _ := json.Marshal(events)
		if err != nil || len(events.Events) != 1 || !strings.Contains(string(said), []string{"AS64666", "the neighbor"}[i]) || strings.Contains(string(said), foreign) {
			t.Errorf("routing events: %s, %v", said, err)
		}
	}
}
