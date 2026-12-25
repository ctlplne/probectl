// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package agenttransport_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// G1 (blind test): an agent's own path toward its tenant's test is stored
// under that agent's vantage, apart from the control plane's history; another
// tenant's test, a different target, a malformed trace and a burst are refused.
func TestAgentPathReportIsTenantBoundAndKeptUnderItsVantage(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	t.Cleanup(pool.Close)
	paths := pathstore.NewMemory()
	var (
		observedMu sync.Mutex
		observed   []agenttransport.AgentPathRound
	)
	ts := startTestServer(ctx, t, pool, func(s *agenttransport.Server) {
		s.WithPathStore(paths).WithPathRoundObserver(func(_ context.Context, round agenttransport.AgentPathRound) {
			observedMu.Lock()
			defer observedMu.Unlock()
			observed = append(observed, round)
		})
	})

	var tenants []string
	tests := map[string]string{}
	for i := range 2 {
		tn, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("path-vantage-%d-%d", i, time.Now().UnixNano()), "Path vantage")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tn.ID)
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "shop", Type: "http", Target: "https://shop.example/cart",
				IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true})
			if err == nil {
				tests[tn.ID] = test.ID
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, tenants)
	})

	own := tenants[0]
	agentID := newUUID(t)
	cc, ck, err := ts.ca.IssueClientCert(agentID, crypto.AgentSPIFFEID(own, agentID), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg, err := crypto.ClientMTLSConfig(writeTemp(t, dir, "a.crt", cc), writeTemp(t, dir, "a.key", ck), ts.caFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerName = "localhost"
	conn, err := grpc.NewClient(ts.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	rpc := agentv1.NewAgentServiceClient(conn)
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := rpc.Register(rctx, &agentv1.RegisterRequest{Hostname: "edge", AgentVersion: "0.0.0-dev", Capabilities: []string{"http"}}); err != nil {
		t.Fatalf("register: %v", err)
	}

	trace := func(target string) []byte {
		b, err := json.Marshal(path.Path{Target: target, TargetIP: "203.0.113.10", Mode: "icmp", Vantage: "control_plane",
			Hops: []path.Hop{
				{TTL: 1, Nodes: []path.HopNode{{IP: "10.0.0.1", Sent: 3, Received: 3}}},
				{TTL: 2, Nodes: []path.HopNode{{IP: "203.0.113.10", Sent: 3, Received: 3}}},
			}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	code := status.Code

	if _, err := rpc.ReportPath(rctx, &agentv1.ReportPathRequest{TestId: tests[tenants[1]], PathJson: trace("shop.example")}); code(err) != codes.NotFound {
		t.Fatalf("another tenant's test = %v, want NotFound", err)
	}
	if _, err := rpc.ReportPath(rctx, &agentv1.ReportPathRequest{TestId: tests[own], PathJson: trace("elsewhere.example")}); code(err) != codes.InvalidArgument {
		t.Fatalf("a different target = %v, want InvalidArgument", err)
	}
	if _, err := rpc.ReportPath(rctx, &agentv1.ReportPathRequest{TestId: tests[own], PathJson: []byte(`{"target":"shop.example","hops":[]}`)}); code(err) != codes.InvalidArgument {
		t.Fatalf("an empty trace = %v, want InvalidArgument", err)
	}
	if _, err := rpc.ReportPath(rctx, &agentv1.ReportPathRequest{TestId: tests[own], PathJson: trace("shop.example")}); err != nil {
		t.Fatalf("own report: %v", err)
	}
	if _, err := rpc.ReportPath(rctx, &agentv1.ReportPathRequest{TestId: tests[own], PathJson: trace("shop.example")}); code(err) != codes.ResourceExhausted {
		t.Fatalf("an immediate second round = %v, want ResourceExhausted", err)
	}

	vantage := path.AgentVantage(agentID)
	key := path.VantageKey("shop.example", vantage)
	stored, found, err := paths.Latest(ctx, own, key)
	if err != nil || !found || stored.Vantage != vantage || len(stored.Hops) != 2 {
		t.Fatalf("stored = %+v found=%v err=%v, want the agent's round under its vantage", stored, found, err)
	}
	if _, found, _ := paths.Latest(ctx, own, "shop.example"); found {
		t.Fatal("an agent round landed in the control plane's history")
	}
	if _, found, _ := paths.Latest(ctx, tenants[1], key); found {
		t.Fatal("an agent round is readable by another tenant")
	}

	// FX-47b: only the stored round reaches the path change evaluation, under
	// the certificate's tenant and agent, dated by the receipt clock the
	// store kept, never claimed as a control-plane-timed discovery.
	observedMu.Lock()
	rounds := append([]agenttransport.AgentPathRound(nil), observed...)
	observedMu.Unlock()
	if len(rounds) != 1 || rounds[0].TenantID != own || rounds[0].AgentID != agentID || rounds[0].TestID != tests[own] ||
		rounds[0].RoundID == "" || rounds[0].ReceivedAt.IsZero() || rounds[0].Path.Target != "shop.example" || len(rounds[0].Path.Hops) != 2 {
		t.Fatalf("observed rounds = %+v, want the one stored round", rounds)
	}
	kept, err := paths.History(tenancy.WithTenant(ctx, tenancy.ID(own)), own, key, pathstore.HistoryQuery{IDs: []string{rounds[0].RoundID}})
	if err != nil || len(kept) != 1 || !kept[0].ObservedAt.Equal(rounds[0].ReceivedAt) || kept[0].TrustedDiscoveryTime {
		t.Fatalf("stored round = %+v, %v; want it dated by the receipt %s and untrusted", kept, err, rounds[0].ReceivedAt)
	}
}
