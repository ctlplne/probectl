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
	"github.com/ctlplne/probectl/internal/testspec"
)

// Agent-to-agent tests: an agent registers the address its peers probe; an
// agent test's path rounds come only from the agents the test names, each
// traced toward its own peer's advertised address, and are kept under the
// test's target agent so history survives an address change.
func TestAgentTestPathReportsComeOnlyFromItsAgents(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	t.Cleanup(pool.Close)
	paths := pathstore.NewMemory()
	ts := startTestServer(ctx, t, pool, func(s *agenttransport.Server) { s.WithPathStore(paths) })

	tn, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("a2a-path-%d", time.Now().UnixNano()), "A2A path")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1::uuid`, tn.ID)
	})
	source, target, bystander := newUUID(t), newUUID(t), newUUID(t)
	dial := func(agentID string) agentv1.AgentServiceClient {
		t.Helper()
		cc, ck, err := ts.ca.IssueClientCert(agentID, crypto.AgentSPIFFEID(tn.ID, agentID), time.Hour)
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
		return agentv1.NewAgentServiceClient(conn)
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	register := func(rpc agentv1.AgentServiceClient, name, addr string) error {
		_, err := rpc.Register(rctx, &agentv1.RegisterRequest{Hostname: name, AgentVersion: "0.0.0-dev",
			Capabilities: []string{"icmp"}, AdvertiseAddress: addr})
		return err
	}
	src, tgt, by := dial(source), dial(target), dial(bystander)
	if err := register(src, "branch", "203.0.113.7:9000"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a malformed advertise address = %v, want InvalidArgument", err)
	}
	for _, a := range []struct {
		rpc        agentv1.AgentServiceClient
		name, addr string
	}{{src, "branch", "198.51.100.10"}, {tgt, "datacenter", "203.0.113.20"}, {by, "lab", "192.0.2.30"}} {
		if err := register(a.rpc, a.name, a.addr); err != nil {
			t.Fatalf("register %s: %v", a.name, err)
		}
	}

	var testID string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		addrs, err := (store.Agents{}).AdvertisedAddresses(ctx, sc, []string{source, target, bystander})
		if err != nil {
			return err
		}
		if addrs[source] != "198.51.100.10" || addrs[target] != "203.0.113.20" || addrs[bystander] != "192.0.2.30" {
			return fmt.Errorf("stored addresses = %v", addrs)
		}
		test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "branch to datacenter", Type: testspec.AgentType,
			Target: target, IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true,
			Params: map[string]string{testspec.SourceAgentsParam: source, testspec.DirectionParam: testspec.DirectionBoth}})
		if err == nil {
			testID = test.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	trace := func(toward, ip string) []byte {
		b, err := json.Marshal(path.Path{Target: toward, TargetIP: ip, Mode: "icmp",
			Hops: []path.Hop{
				{TTL: 1, Nodes: []path.HopNode{{IP: "10.0.0.1", Sent: 3, Received: 3}}},
				{TTL: 2, Nodes: []path.HopNode{{IP: ip, Sent: 3, Received: 3}}},
			}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	report := func(rpc agentv1.AgentServiceClient, toward string) error {
		_, err := rpc.ReportPath(rctx, &agentv1.ReportPathRequest{TestId: testID, PathJson: trace(toward, toward)})
		return err
	}
	if err := report(by, "203.0.113.20"); status.Code(err) != codes.NotFound {
		t.Fatalf("an agent the test does not name = %v, want NotFound", err)
	}
	if err := report(src, "192.0.2.30"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a source tracing somewhere other than its peer = %v, want InvalidArgument", err)
	}
	if err := report(src, target); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a trace toward the agent id instead of its address = %v, want InvalidArgument", err)
	}
	if err := report(src, "203.0.113.20"); err != nil {
		t.Fatalf("the source's round toward the target: %v", err)
	}
	if err := report(tgt, "198.51.100.10"); err != nil {
		t.Fatalf("the target's round back toward the source: %v", err)
	}
	for agentID, toward := range map[string]string{source: "203.0.113.20", target: "198.51.100.10"} {
		stored, found, err := paths.Latest(ctx, tn.ID, path.VantageKey(target, path.AgentVantage(agentID)))
		if err != nil || !found || stored.TargetIP != toward {
			t.Fatalf("round of %s = %+v found=%v err=%v, want it kept under the target agent's key", agentID, stored, found, err)
		}
	}

	// A changed address moves the agents to it: a round toward the old one is
	// refused, and history stays under the same key.
	if err := register(tgt, "datacenter", "203.0.113.21"); err != nil {
		t.Fatal(err)
	}
	if err := report(src, "203.0.113.20"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a round toward the old address = %v, want InvalidArgument", err)
	}
}
