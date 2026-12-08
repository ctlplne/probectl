// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestCoverageEvidenceRetentionAndReplayBounds(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tenant, err := NewTenants(pool).Create(ctx, fmt.Sprintf("coverage-bound-%d", time.Now().UnixNano()), "Coverage Bound")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pool.Exec(ctx, `DELETE FROM public.tenants WHERE id=$1::uuid`, tenant.ID) }()
	var testID string
	agentID, err := crypto.UUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	inTenant(ctx, t, pool, tenant.ID, func(ctx context.Context, sc tenancy.Scope) error {
		created, err := (Tests{}).Create(ctx, sc, TestInput{Name: "bounded", Type: "tcp",
			Target: "example:443", IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true})
		if err != nil {
			return err
		}
		testID = created.ID
		_, err = (Agents{}).Register(ctx, sc, agentID, "bounded-agent", "bounded-host", "v1",
			"spiffe://probectl/tenant/"+tenant.ID+"/agent/"+agentID, []string{"tcp"})
		return err
	})
	base := time.Now().Add(-time.Minute).UTC()
	observation := CoverageObservation{TestID: testID, AgentID: agentID, ProbeFamily: "tcp",
		Target: "example:443", ResultID: "newest", IntervalSeconds: "60", ObservedAt: base}
	inTenant(ctx, t, pool, tenant.ID, func(ctx context.Context, sc tenancy.Scope) error {
		// Seed at the exact high-water mark in one statement. The next accepted
		// result must prune 128 oldest rounds and preserve their watermark.
		if _, err := sc.Q.Exec(ctx, `INSERT INTO coverage_evidence_state
			(tenant_id,started_at,recent_count) VALUES ($1::uuid,$2,2047)`, tenant.ID, base.Add(-24*time.Hour)); err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `INSERT INTO coverage_evidence_recent
			(tenant_id,result_id,test_id,agent_id,probe_family,target,observed_at,interval_seconds)
			SELECT $1::uuid,'old-'||g,$2::uuid,$3::uuid,'tcp','example:443',
			$4::timestamptz - (2048-g)*interval '1 second','60'
			FROM generate_series(1,2047) AS g`, tenant.ID, testID, agentID, base); err != nil {
			return err
		}
		repo := CoverageEvidenceRecords{}
		if accepted, err := repo.Record(ctx, sc, observation); err != nil || !accepted {
			return fmt.Errorf("record newest: accepted=%t err=%w", accepted, err)
		}
		replay := observation
		replay.ObservedAt = base.Add(time.Second)
		if accepted, err := repo.Record(ctx, sc, replay); err != nil || !accepted {
			return fmt.Errorf("replay newest: accepted=%t err=%w", accepted, err)
		}
		snapshot, err := repo.Snapshot(ctx, sc)
		if err != nil {
			return err
		}
		if len(snapshot.Recent) != CoverageRecentLimit-coverageRecentTrim ||
			len(snapshot.Latest) != 1 || snapshot.Latest[0].ResultID != "newest" ||
			!snapshot.Latest[0].ObservedAt.Equal(base.Truncate(time.Microsecond)) ||
			!snapshot.IncompleteThrough.After(base.Add(-time.Hour)) {
			return fmt.Errorf("retention/replay bound failed: recent=%d latest=%+v watermark=%s",
				len(snapshot.Recent), snapshot.Latest, snapshot.IncompleteThrough)
		}
		// Subject erasure removes only matching result rows. A later write must
		// reconcile the non-subject state count instead of deleting siblings.
		if _, err := sc.Q.Exec(ctx, `DELETE FROM coverage_evidence_recent
			WHERE tenant_id=$1::uuid AND result_id<>'newest'`, tenant.ID); err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `UPDATE coverage_evidence_state SET recent_count=2047
			WHERE tenant_id=$1::uuid`, tenant.ID); err != nil {
			return err
		}
		observation.ResultID = "after-erasure"
		observation.ObservedAt = base.Add(time.Second)
		if accepted, err := repo.Record(ctx, sc, observation); err != nil || !accepted {
			return fmt.Errorf("record after subject erasure: accepted=%t err=%w", accepted, err)
		}
		var reconciled int
		if err := sc.Q.QueryRow(ctx, `SELECT recent_count FROM coverage_evidence_state
			WHERE tenant_id=$1::uuid`, tenant.ID).Scan(&reconciled); err != nil {
			return err
		}
		if reconciled != 2 {
			return fmt.Errorf("subject erasure stale count pruned sibling result: count=%d", reconciled)
		}
		// Seed the exact latest-series bound, then admit a real new series.
		// Retention must evict the oldest row and report unknown absence.
		if _, err := sc.Q.Exec(ctx, `DELETE FROM coverage_evidence_latest WHERE tenant_id=$1::uuid`, tenant.ID); err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `INSERT INTO tests (id,tenant_id,name,type,target)
			SELECT gen_random_uuid(),$1::uuid,'bulk-'||g,'tcp','old.example:443'
			FROM generate_series(1,5000) AS g`, tenant.ID); err != nil {
			return err
		}
		if _, err := sc.Q.Exec(ctx, `INSERT INTO coverage_evidence_latest
			(tenant_id,test_id,agent_id,probe_family,target,observed_at,result_id,interval_seconds)
			SELECT $1::uuid,t.id,$2::uuid,'tcp','old.example:443',
			$3::timestamptz - interval '1 day',t.name,'60'
			FROM tests t WHERE t.tenant_id=$1::uuid AND t.name LIKE 'bulk-%'`, tenant.ID, agentID, base); err != nil {
			return err
		}
		observation.ResultID = "after-bound"
		observation.ObservedAt = base.Add(2 * time.Second)
		if accepted, err := repo.Record(ctx, sc, observation); err != nil || !accepted {
			return fmt.Errorf("record after latest bound: accepted=%t err=%w", accepted, err)
		}
		snapshot, err = repo.Snapshot(ctx, sc)
		if err != nil {
			return err
		}
		if len(snapshot.Latest) != CoverageLatestLimit || !snapshot.LatestTruncated ||
			snapshot.Latest[0].ResultID != "after-bound" || len(snapshot.Recent) != 3 {
			return fmt.Errorf("latest-series bound failed: latest=%d truncated=%t newest=%s recent=%d",
				len(snapshot.Latest), snapshot.LatestTruncated, snapshot.Latest[0].ResultID, len(snapshot.Recent))
		}
		return nil
	})
}

func TestCoverageEvidenceTwoTenantStorageBoundary(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	t.Cleanup(pool.Close)
	type fixture struct{ tenantID, testID, agentID, target string }
	seed := func(name string) fixture {
		t.Helper()
		tenant, err := NewTenants(pool).Create(ctx,
			fmt.Sprintf("coverage-rls-%s-%d", name, time.Now().UnixNano()), name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id=$1::uuid`, tenant.ID)
		})
		agentID, err := crypto.UUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{tenantID: tenant.ID, agentID: agentID, target: name + ".example:443"}
		inTenant(ctx, t, pool, f.tenantID, func(ctx context.Context, sc tenancy.Scope) error {
			created, err := (Tests{}).Create(ctx, sc, TestInput{Name: name, Type: "tcp",
				Target: f.target, IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true})
			if err != nil {
				return err
			}
			f.testID = created.ID
			_, err = (Agents{}).Register(ctx, sc, agentID, name+"-agent", name+"-host", "v1",
				"spiffe://probectl/tenant/"+f.tenantID+"/agent/"+agentID, []string{"tcp"})
			if err != nil {
				return err
			}
			accepted, err := (CoverageEvidenceRecords{}).Record(ctx, sc, CoverageObservation{
				TestID: f.testID, AgentID: f.agentID, ProbeFamily: "tcp", Target: f.target,
				ResultID: "result-" + name, IntervalSeconds: "60", ObservedAt: time.Now().UTC(),
			})
			if !accepted || err != nil {
				return fmt.Errorf("seed coverage %s: accepted=%t err=%w", name, accepted, err)
			}
			return nil
		})
		return f
	}
	a := seed("a")
	b := seed("b")
	for _, tc := range []struct{ own, foreign fixture }{{a, b}, {b, a}} {
		inTenant(ctx, t, pool, tc.own.tenantID, func(ctx context.Context, sc tenancy.Scope) error {
			snapshot, err := (CoverageEvidenceRecords{}).Snapshot(ctx, sc)
			if err != nil {
				return err
			}
			if len(snapshot.Latest) != 1 || snapshot.Latest[0].Target != tc.own.target ||
				len(snapshot.Recent) != 1 || snapshot.Recent[0].Target != tc.own.target {
				return fmt.Errorf("tenant %s saw foreign evidence: %+v", tc.own.tenantID, snapshot)
			}
			var foreignRows int
			if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM public.coverage_evidence_latest
				WHERE tenant_id=$1::uuid`, tc.foreign.tenantID).Scan(&foreignRows); err != nil {
				return err
			}
			if foreignRows != 0 {
				return fmt.Errorf("tenant %s read %d foreign rows", tc.own.tenantID, foreignRows)
			}
			accepted, err := (CoverageEvidenceRecords{}).Record(ctx, sc, CoverageObservation{
				TestID: tc.foreign.testID, AgentID: tc.foreign.agentID, ProbeFamily: "tcp",
				Target: tc.foreign.target, ResultID: "forged", IntervalSeconds: "60", ObservedAt: time.Now().UTC(),
			})
			if err != nil || accepted {
				return fmt.Errorf("foreign test/agent pair accepted: accepted=%t err=%v", accepted, err)
			}
			return nil
		})
	}
	// Losing the state row while evidence remains is a storage inconsistency,
	// never a reason to return an empty/uncovered snapshot.
	inTenant(ctx, t, pool, a.tenantID, func(ctx context.Context, sc tenancy.Scope) error {
		if _, err := sc.Q.Exec(ctx, `DELETE FROM coverage_evidence_state
			WHERE tenant_id=$1::uuid`, a.tenantID); err != nil {
			return err
		}
		if _, err := (CoverageEvidenceRecords{}).Snapshot(ctx, sc); err == nil {
			return fmt.Errorf("coverage rows without state were reported as no evidence")
		}
		return nil
	})
}
