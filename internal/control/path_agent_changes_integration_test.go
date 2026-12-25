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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/topology"
)

// TestAgentRoundsConfirmPathChangesPerAgent (FX-47b): two of a tenant's
// branch agents report rounds toward one test. One agent's path re-marks EF
// to CS0 and loses MTU over two rounds; the other stays steady. Each agent is
// its own lineage dated by the control plane's receipt clock: the changed one
// confirms the change and opens an incident, the steady one records nothing,
// and the audit entry names the agent. A round that claims another tenant
// for this tenant's test changes nothing.
func TestAgentRoundsConfirmPathChangesPerAgent(t *testing.T) {
	f := newPathChangeStorageFixture(t)
	f.server.topo = topology.NewMemoryStore()
	ctx := context.Background()
	var tests [2]string
	for lane, tenant := range f.tenants {
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			owned, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: "branch voice", Type: "icmp", Target: "9.9.9.9",
				IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true, Params: map[string]string{"path_dscp": "EF"}})
			if err == nil {
				tests[lane] = owned.ID
			}
			return err
		})
	}
	agentID := func() string {
		id, err := crypto.UUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	changed, steady, sibling := agentID(), agentID(), agentID()
	report := func(tenant, agent, test, phase string) {
		t.Helper()
		vantage := path.AgentVantage(agent)
		round := signalRound("9.9.9.9", phase)
		seen := *round
		round.Target, round.Vantage = path.VantageKey("9.9.9.9", vantage), vantage
		at := time.Now().UTC().Truncate(time.Millisecond)
		saveCtx := pathstore.WithReceivedAt(pathstore.WithDiscoveryTest(tenancy.WithTenant(ctx, tenancy.ID(tenant)), test), at)
		saveCtx, roundID, err := pathstore.NewDiscoveryRound(saveCtx)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.server.pathStore.Save(saveCtx, tenant, round); err != nil {
			t.Fatal(err)
		}
		f.server.ObserveAgentPathRound(ctx, agenttransport.AgentPathRound{TenantID: tenant, AgentID: agent, TestID: test, RoundID: roundID, ReceivedAt: at, Path: seen})
		time.Sleep(3 * time.Millisecond) // the next receipt is a later clock reading
	}
	for _, phase := range []string{"steady", "bleached", "bleached"} {
		report(f.tenants[0], changed, tests[0], phase)
		report(f.tenants[0], steady, tests[0], "steady")
		report(f.tenants[1], sibling, tests[1], "steady")
	}
	stateOf := func(tenant, test string) map[string]pathChangeState {
		t.Helper()
		var raw []byte
		f.in(tenant, func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT coalesce(path_change_state,'{}'::jsonb)::text FROM tests WHERE id=$1`, test).Scan(&raw)
		})
		var state map[string]pathChangeState
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := stateOf(f.tenants[0], tests[0])
	// A round claiming the sibling tenant for this tenant's test is refused at
	// the test lookup, under the sibling's own scope.
	f.server.ObserveAgentPathRound(ctx, agenttransport.AgentPathRound{TenantID: f.tenants[1], AgentID: sibling, TestID: tests[0],
		RoundID: "forged", ReceivedAt: time.Now().UTC().Truncate(time.Millisecond), Path: *signalRound("203.0.113.66", "steady")})
	after := stateOf(f.tenants[0], tests[0])
	if len(after) != 2 || len(before) != 2 {
		t.Fatalf("want one lineage per agent, got %d then %d", len(before), len(after))
	}
	for key, lineage := range before {
		if !after[key].LastStart.Equal(lineage.LastStart) {
			t.Fatal("another tenant's round moved this tenant's path change state")
		}
	}

	// Each trace is on the map of its own tenant, and the refused one is on none.
	for lane, tenant := range f.tenants {
		graph, err := f.server.topo.ForTenant(tenant)
		if err != nil {
			t.Fatal(err)
		}
		var agents, targets []string
		for _, node := range graph.Latest().Nodes {
			switch node.Kind {
			case topology.NodeAgent:
				agents = append(agents, node.ID)
			case topology.NodeHost:
				targets = append(targets, node.Label)
			}
		}
		want := [][]string{{"agent:" + changed, "agent:" + steady}, {"agent:" + sibling}}[lane]
		slices.Sort(want)
		if !slices.Equal(agents, want) || !slices.Equal(targets, []string{"9.9.9.9"}) {
			t.Fatalf("the map of tenant %d has the agents %v and the targets %v, want %v", lane, agents, targets, want)
		}
	}

	type confirmation struct {
		actor   string
		vantage string
		raised  bool
	}
	var confirmed []confirmation
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		rows, err := sc.Q.Query(ctx, `SELECT a.actor, c.attributes->>'vantage', a.data ? 'incident_id'
			FROM audit_events a JOIN change_events c ON c.id::text = a.data->>'change_id'
			WHERE a.tenant_id=$1 AND a.action='path.change.confirmed' ORDER BY a.seq`, sc.Tenant.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c confirmation
			if err := rows.Scan(&c.actor, &c.vantage, &c.raised); err != nil {
				return err
			}
			confirmed = append(confirmed, c)
		}
		return rows.Err()
	})
	want := path.AgentVantage(changed)
	if len(confirmed) != 1 || confirmed[0].actor != want || confirmed[0].vantage != want || !confirmed[0].raised {
		t.Fatalf("confirmations = %+v, want one incident-raising change named for %s", confirmed, want)
	}
	var incidents int
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE tenant_id=$1 AND title LIKE 'The path to % changed'`, sc.Tenant.String()).Scan(&incidents)
	})
	if incidents != 1 {
		t.Fatalf("want one path change incident, got %d", incidents)
	}
	f.in(f.tenants[1], func(ctx context.Context, sc tenancy.Scope) error {
		var n int
		if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND action='path.change.confirmed'`, sc.Tenant.String()).Scan(&n); err != nil {
			return err
		}
		if n != 0 || strings.TrimSpace(sibling) == "" {
			t.Fatalf("the steady sibling tenant confirmed %d changes", n)
		}
		return nil
	})
}
