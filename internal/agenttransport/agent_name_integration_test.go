//go:build integration

// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agenttransport_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ctlplne/probectl/internal/crypto"
	agentv1 "github.com/ctlplne/probectl/internal/gen/probectl/agent/v1"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// DPR-1119 and DPR-1120: an agent named itself after its host every time it
// connected. The second agent on an equally named host was refused for good,
// and a name an operator chose lasted until the agent's next connection. Over
// the real mutual-TLS transport: both agents connect under names of their own,
// a chosen name survives a reconnect, a plain hostname follows the host, and
// another tenant's names are its own business.
func TestAgentsOnEquallyNamedHostsBothConnect(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	ts := startTestServer(ctx, t, pool)

	tenant := func(slug string) string {
		t.Helper()
		tn, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("%s-%d", slug, time.Now().UnixNano()), slug)
		if err != nil {
			t.Fatal(err)
		}
		return tn.ID
	}
	connect := func(tenantID, agentID, hostname string) error {
		t.Helper()
		cert, key, err := ts.ca.IssueClientCert(agentID, crypto.AgentSPIFFEID(tenantID, agentID), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		cfg, err := crypto.ClientMTLSConfig(writeTemp(t, dir, "client.crt", cert), writeTemp(t, dir, "client.key", key), ts.caFile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ServerName = "localhost"
		conn, err := grpc.NewClient(ts.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, err = agentv1.NewAgentServiceClient(conn).Register(call, &agentv1.RegisterRequest{Hostname: hostname, AgentVersion: "0.0.0-dev"})
		return err
	}
	in := func(tenantID string, fn func(context.Context, tenancy.Scope) error) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, fn); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(tenantID, agentID, name string) {
		t.Helper()
		in(tenantID, func(ctx context.Context, s tenancy.Scope) error {
			a, err := (store.Agents{}).Get(ctx, s, agentID)
			if err == nil && (a.Name != name || a.Status != "online") {
				err = fmt.Errorf("agent is %q and %s, want %q online", a.Name, a.Status, name)
			}
			return err
		})
	}

	red, blue := tenant("same-host-red"), tenant("same-host-blue")
	first, second, foreign := newUUID(t), newUUID(t), newUUID(t)
	for _, c := range []struct{ tenant, agent string }{{red, first}, {red, second}, {blue, foreign}} {
		if err := connect(c.tenant, c.agent, "localhost"); err != nil {
			t.Fatalf("an agent on a host named localhost was refused: %v", err)
		}
	}
	expect(red, first, "localhost")
	expect(red, second, "localhost-"+second[:8])
	expect(blue, foreign, "localhost")

	in(red, func(ctx context.Context, s tenancy.Scope) error {
		_, err := (store.Agents{}).Rename(ctx, s, first, "Pune office")
		return err
	})
	for _, agent := range []string{first, second} {
		if err := connect(red, agent, "localhost"); err != nil {
			t.Fatalf("reconnect: %v", err)
		}
	}
	expect(red, first, "Pune office")
	expect(red, second, "localhost-"+second[:8])

	if err := connect(blue, foreign, "blue-host"); err != nil {
		t.Fatal(err)
	}
	expect(blue, foreign, "blue-host")
}
