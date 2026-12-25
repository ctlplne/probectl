// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// TestCoverageCandidatesCrossTenantIsolation proves the relational agent×test
// join is tenant constrained at the storage layer. Distinct labels, names, and
// targets make any leak immediately visible.
func TestCoverageCandidatesCrossTenantIsolation(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	type fixture struct {
		tenantID string
		testName string
		target   string
		region   string
		site     string
	}
	makeFixture := func(prefix string) fixture {
		suffix := fmt.Sprintf("%d", time.Now().UnixNano())
		tenant, err := NewTenants(pool).Create(ctx, prefix+"-"+suffix, prefix)
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{
			tenantID: tenant.ID, testName: prefix + "-test",
			target: prefix + ".example:443", region: prefix + "-region", site: prefix + "-site",
		}
		inTenant(ctx, t, pool, tenant.ID, func(ctx context.Context, scope tenancy.Scope) error {
			if _, err := (Tests{}).Create(ctx, scope, TestInput{
				Name: f.testName, Type: "tcp", Target: f.target,
				IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true,
			}); err != nil {
				return err
			}
			agentID := covUUID(t)
			_, err := (Agents{}).RegisterWithLabels(
				ctx, scope, agentID, prefix+"-agent", prefix+"-host", "0.1.0",
				"spiffe://probectl/tenant/"+tenant.ID+"/agent/"+agentID,
				[]string{"tcp"}, map[string]string{"region": f.region, "site": f.site},
			)
			return err
		})
		return f
	}

	a := makeFixture("coverage-a")
	b := makeFixture("coverage-b")
	registerCollector := func(tenantID, plane string) {
		t.Helper()
		inTenant(ctx, t, pool, tenantID, func(ctx context.Context, scope tenancy.Scope) error {
			agentID := covUUID(t)
			_, err := (Agents{}).Register(
				ctx, scope, agentID, plane+"-"+agentID, plane+"-"+agentID, "0.1.0",
				"spiffe://probectl/tenant/"+tenantID+"/agent/"+agentID,
				[]string{"collector", plane},
			)
			return err
		})
	}
	registerCollector(a.tenantID, "flow")
	registerCollector(b.tenantID, "bgp")
	registerCollector(b.tenantID, "bgp")
	inTenant(ctx, t, pool, a.tenantID, func(ctx context.Context, scope tenancy.Scope) error {
		rows, err := (Agents{}).CoverageCandidates(ctx, scope, 10)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			t.Fatalf("rows = %d, want 1", len(rows))
		}
		got := rows[0]
		if got.TestName != a.testName || got.Target != a.target || got.Region != a.region || got.Site != a.site {
			t.Fatalf("tenant A row = %+v", got)
		}
		if got.TestName == b.testName || got.Target == b.target || got.Region == b.region || got.Site == b.site {
			t.Fatalf("tenant B labels/test/target leaked into tenant A: %+v", got)
		}
		producers, err := (Agents{}).CoverageProducers(ctx, scope)
		if err != nil {
			return err
		}
		if producers.Flow != 1 || producers.Routing != 0 {
			t.Fatalf("tenant A producer counts = %+v, want one flow and no tenant B routing collectors", producers)
		}
		return nil
	})
}

// Exact evidence may recover an incompatible owned vantage, but cannot pull
// another tenant's agent or test through the relational boundary.
func TestCoverageHistoricalEvidenceCrossTenantIsolation(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	type fixture struct{ tenant, test, agent string }
	makeFixture := func(prefix string) fixture {
		tenant, err := NewTenants(pool).Create(ctx, fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()), prefix)
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{tenant: tenant.ID, agent: covUUID(t)}
		inTenant(ctx, t, pool, f.tenant, func(ctx context.Context, s tenancy.Scope) error {
			test, err := (Tests{}).Create(ctx, s, TestInput{Name: prefix, Type: "dns", Target: "shared.example", IntervalSeconds: 30, TimeoutSeconds: 5, Enabled: true})
			if err != nil {
				return err
			}
			f.test = test.ID
			_, err = (Agents{}).RegisterWithLabels(ctx, s, f.agent, prefix, prefix, "0.1.0",
				"spiffe://probectl/tenant/"+f.tenant+"/agent/"+f.agent, []string{"browser"}, map[string]string{"site": prefix})
			return err
		})
		return f
	}
	a, b := makeFixture("history-a"), makeFixture("history-b")
	for _, own := range []fixture{a, b} {
		foreign := b
		if own == b {
			foreign = a
		}
		inTenant(ctx, t, pool, own.tenant, func(ctx context.Context, s tenancy.Scope) error {
			refs := []CoverageEvidence{
				{TestID: own.test, AgentID: own.agent, ProbeFamily: "dns", Target: "shared.example"},
				{TestID: own.test, AgentID: foreign.agent, ProbeFamily: "dns", Target: "shared.example"},
				{TestID: foreign.test, AgentID: foreign.agent, ProbeFamily: "dns", Target: "shared.example"},
			}
			rows, err := (Agents{}).CoverageCandidates(ctx, s, 10, refs...)
			if err != nil {
				return err
			}
			if len(rows) != 1 || rows[0].AgentID != own.agent || rows[0].TestID != own.test || !rows[0].EvidenceOnly {
				t.Fatalf("historical owned candidate or isolation failed: %+v", rows)
			}
			for _, bad := range []CoverageEvidence{
				{TestID: own.test, AgentID: own.agent, ProbeFamily: "http", Target: "shared.example"},
				{TestID: own.test, AgentID: own.agent, ProbeFamily: "dns", Target: "different.example"},
				{TestID: own.test, AgentID: foreign.agent, ProbeFamily: "dns", Target: "shared.example"},
			} {
				rows, err = (Agents{}).CoverageCandidates(ctx, s, 10, bad)
				if err != nil {
					return err
				}
				if len(rows) != 1 || rows[0].AgentID != "" || rows[0].EvidenceOnly {
					t.Fatalf("unmatched evidence gained a vantage: %+v", rows)
				}
			}
			return nil
		})
	}
}

// DPR-1123: an agent test is run by the agents it names and by no other, so
// they are its vantages, whatever they or anybody else can also do. A name that
// belongs to another tenant's agent never joins.
func TestCoverageCandidatesOfAnAgentTestAreItsOwnAgents(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	newTenant := func(slug string) string {
		t.Helper()
		tn, err := NewTenants(pool).Create(ctx, fmt.Sprintf("%s-%d", slug, time.Now().UnixNano()), slug)
		if err != nil {
			t.Fatal(err)
		}
		return tn.ID
	}
	a, b := newTenant("agent-test-a"), newTenant("agent-test-b")
	hq, branch, wildcard, foreign := covUUID(t), covUUID(t), covUUID(t), covUUID(t)
	register := func(tenant, agent, site string, capabilities []string) {
		t.Helper()
		inTenant(ctx, t, pool, tenant, func(ctx context.Context, s tenancy.Scope) error {
			_, err := (Agents{}).RegisterWithLabels(ctx, s, agent, site, site, "0.1.0", "", capabilities, map[string]string{"site": site})
			return err
		})
	}
	register(a, hq, "hq", []string{"icmp"})
	register(a, branch, "branch", []string{"http"})
	register(a, wildcard, "wildcard", nil) // no list means it runs anything
	register(b, foreign, "foreign", nil)

	inTenant(ctx, t, pool, a, func(ctx context.Context, s tenancy.Scope) error {
		for name, tc := range map[string]struct {
			params map[string]string
			want   []string
		}{
			"both ways": {map[string]string{testspec.SourceAgentsParam: branch, testspec.DirectionParam: testspec.DirectionBoth}, []string{branch, hq}},
			"one way":   {map[string]string{testspec.SourceAgentsParam: branch}, []string{branch}},
		} {
			test, err := (Tests{}).Create(ctx, s, TestInput{Name: name, Type: testspec.AgentType, Target: hq, Params: tc.params, IntervalSeconds: 30, TimeoutSeconds: 3, Enabled: true})
			if err != nil {
				return err
			}
			// The database would refuse this name through the API; prove the read
			// does not depend on that.
			if _, err := s.Q.Exec(ctx, `UPDATE tests SET params = jsonb_set(params, '{source_agents}', to_jsonb($2::text)) WHERE id = $1`, test.ID, branch+","+foreign); err != nil {
				return err
			}
			rows, err := (Agents{}).CoverageCandidates(ctx, s, 50)
			if err != nil {
				return err
			}
			var got []string
			for _, row := range rows {
				if row.TestID == test.ID {
					if row.EvidenceOnly || row.ProbeFamily != testspec.AgentType {
						t.Errorf("%s: %+v", name, row)
					}
					got = append(got, row.AgentID)
				}
			}
			slices.Sort(got)
			slices.Sort(tc.want)
			if !slices.Equal(got, tc.want) {
				t.Errorf("%s: vantages %v, want the test's own agents %v", name, got, tc.want)
			}
		}
		// A test for one computer leaves no gap at the others (DPR-1368).
		own, err := (Tests{}).Create(ctx, s, TestInput{Name: "gateway", Type: "icmp", Target: "192.0.2.1", Params: map[string]string{testspec.RunOnAgentsParam: wildcard},
			IntervalSeconds: 30, TimeoutSeconds: 3, Enabled: true})
		if err != nil {
			return err
		}
		rows, err := (Agents{}).CoverageCandidates(ctx, s, 50)
		for _, row := range rows {
			if row.TestID == own.ID && row.AgentID != wildcard {
				t.Errorf("an agent that the test does not name counts as a place for it: %+v", row)
			}
		}
		if !slices.ContainsFunc(rows, func(row CoverageCandidate) bool { return row.TestID == own.ID && row.AgentID == wildcard }) {
			t.Errorf("the agent that it names does not count")
		}
		return err
	})
}
