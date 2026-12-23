// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package store

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/entity"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Storing flows must not depend on route evidence that does not exist or has no room. A
// router that nobody assigned to a routing context used to leave a receipt for every flow,
// and every flow added up all receipts before it.
func TestFlowsWithoutRouteEvidenceCostNothing(t *testing.T) {
	f := newRoleInputsFixture(t)
	assigned, unassigned := netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("198.51.100.77")
	flows := func(name string, exporter netip.Addr, count int) []entity.FlowCaptureWitness {
		out := make([]entity.FlowCaptureWitness, count)
		for i := range out {
			out[i] = entity.FlowCaptureWitness{RawDigest: routingCaptureHash([]byte(name + strconv.Itoa(i))), Input: BGPRoutingFlowInput{Exporter: exporter,
				Source: netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), Destination: netip.MustParseAddr("203.0.113.200"), Protocol: "netflow9", Domain: 1}}
		}
		return out
	}
	stored := func(tenant string) (receipts, charged int64) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), f.pool, func(ctx context.Context, sc tenancy.Scope) error {
			if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM bgp_flow_capture_receipts WHERE tenant_id=$1`, tenant).Scan(&receipts); err != nil {
				return err
			}
			var err error
			charged, err = routingStateBytesInScope(ctx, sc)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return receipts, charged
	}
	owner := tenancy.WithTenant(t.Context(), tenancy.ID(f.tenants[0]))
	stage := func(service *BGPRoutingFlowCaptures, budget BGPRoutingBudget, witnesses []entity.FlowCaptureWitness) []BGPRoutingCaptureReference {
		t.Helper()
		refs, err := service.StageRaw(owner, "role-listener", witnesses, budget)
		if err != nil || len(refs) != len(witnesses) {
			t.Fatalf("%d of %d flows staged: %v", len(refs), len(witnesses), err)
		}
		for i, ref := range refs {
			if key, err := service.captureKey(owner, "role-listener", witnesses[i].RawDigest, witnesses[i].Input, budget); err != nil || ref.Key != key || ref.CapturedAt.IsZero() {
				t.Fatalf("flow %d got the reference %+v: %v", i, ref, err)
			}
		}
		return refs
	}
	unretained := func(refs []BGPRoutingCaptureReference) (count int) {
		for _, ref := range refs {
			if ref.Unretained {
				count++
			}
		}
		return count
	}
	service := NewBGPRoutingFlowCaptures(f.pool)
	_, before := stored(f.tenants[0])

	if refs := stage(service, routingViewBudget(), flows("nobody", unassigned, 300)); unretained(refs) != 300 {
		t.Errorf("%d of 300 flows of an unassigned router were kept", 300-unretained(refs))
	}
	if refs, err := service.CaptureAuthenticatedBatch(owner, "role-listener", flows("nobody", unassigned, 3), routingViewBudget()); err != nil || unretained(refs) != 3 {
		t.Errorf("authenticated flows of an unassigned router: %+v, %v", refs, err)
	}
	if receipts, charged := stored(f.tenants[0]); receipts != 0 || charged != before {
		t.Errorf("flows without evidence left %d receipts and took %d bytes", receipts, charged-before)
	}

	// An assigned router whose routes nobody reported keeps its first answer, as before.
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `INSERT INTO entity_source_contexts(tenant_id,agent_id,source_kind,source_ref,context_id)
			VALUES($1,'role-listener','flow_exporter',$2,$3)`, f.tenants[0], assigned.String(), f.contextID)
		return err
	})
	mixed := append(flows("assigned", assigned, 4), flows("nobody", unassigned, 4)...)
	first := stage(service, routingViewBudget(), mixed)
	if unretained(first) != 4 || unretained(first[:4]) != 0 {
		t.Fatalf("of four assigned and four unassigned flows %d were not kept", unretained(first))
	}
	for i, again := range stage(service, routingViewBudget(), mixed)[:4] {
		if again != first[i] {
			t.Errorf("a retry changed the first reference of flow %d from %+v to %+v", i, first[i], again)
		}
	}
	if receipts, _ := stored(f.tenants[0]); receipts != 4 {
		t.Errorf("%d receipts, want the four of the assigned router", receipts)
	}

	// No time, or no room: the flows are stored without evidence, and nothing fails.
	if refs := stage(NewBGPRoutingFlowCaptures(f.pool).WithPatience(time.Nanosecond), routingViewBudget(), flows("hurry", assigned, 5)); unretained(refs) != 5 {
		t.Errorf("a batch without time kept %d flows", 5-unretained(refs))
	}
	_, used := stored(f.tenants[0])
	tight := routingViewBudget()
	tight.StateBytes = used + 2*2048
	if refs := stage(service, tight, flows("full", assigned, 5)); unretained(refs) != 3 || unretained(refs[:2]) != 0 {
		t.Errorf("room for two flows kept %d", 5-unretained(refs))
	}
	if refs := stage(service, routingViewBudget(), flows("after", assigned, 2)); unretained(refs) != 2 {
		t.Error("a full tenant was asked again at once")
	}
	if receipts, _ := stored(f.tenants[1]); receipts != 0 {
		t.Errorf("another tenant holds %d receipts", receipts)
	}

	// The evidence goes when the flows go, and what older releases kept for nothing
	// goes at once.
	prune := NewRouteEvidencePruner(f.pool)
	if pruned, err := prune(t.Context(), f.tenants[0], time.Now().Add(-time.Hour)); err != nil || pruned != 0 {
		t.Errorf("evidence of flows that are still here was pruned: %d, %v", pruned, err)
	}
	if pruned, err := prune(t.Context(), f.tenants[1], time.Now().Add(time.Hour)); err != nil || pruned != 0 {
		t.Errorf("another tenant's sweep removed %d rows: %v", pruned, err)
	}
	if receipts, _ := stored(f.tenants[0]); receipts != 6 {
		t.Fatalf("%d receipts before the flows expire, want 6", receipts)
	}
	if pruned, err := prune(t.Context(), f.tenants[0], time.Now().Add(time.Hour)); err != nil || pruned != 6 {
		t.Errorf("%d of 6 expired receipts pruned: %v", pruned, err)
	}
	stage(service, routingViewBudget(), flows("later", assigned, 0+1))
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		if _, err := sc.Q.Exec(ctx, `INSERT INTO bgp_flow_capture_receipts(tenant_id,flow_key,captured_at_unix_nanos,outcome)
			SELECT $1,decode(lpad(to_hex(n),64,'0'),'hex'),1,'unavailable' FROM generate_series(1,3) n`, f.tenants[0]); err != nil {
			return err
		}
		_, err := sc.Q.Exec(ctx, `DELETE FROM entity_source_contexts WHERE tenant_id=$1 AND source_kind='flow_exporter'`, f.tenants[0])
		return err
	})
	if pruned, err := prune(t.Context(), f.tenants[0], time.Time{}); err != nil || pruned != 3 {
		t.Errorf("%d of 3 useless receipts pruned: %v", pruned, err)
	}
}

// What a tenant stores is added up about once a minute, not once per flow.
func TestRoutingUsageIsNotAddedUpForEveryFlow(t *testing.T) {
	f := newRoleInputsFixture(t)
	usage := newEvidenceUsage(routingStateBytesInScope, errRoutingCaptureStorageFull)
	f.in(f.tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		actual, err := routingStateBytesInScope(ctx, sc)
		if err != nil {
			return err
		}
		if err := usage.admit(ctx, sc, 100, actual+1000); err != nil {
			t.Fatal(err)
		}
		counted := usage.tenants[sc.Tenant].at
		for range 9 {
			if err := usage.admit(ctx, sc, 100, actual+1000); err != nil {
				t.Fatal(err)
			}
		}
		if entry := usage.tenants[sc.Tenant]; !entry.at.Equal(counted) || entry.bytes != actual+1000 {
			t.Errorf("ten small flows left %+v, want one count and %d bytes", entry, actual+1000)
		}
		// The ten were never written. Before it refuses, it counts again and finds room.
		if err := usage.admit(ctx, sc, 100, actual+1000); err != nil {
			t.Errorf("refused by an old number: %v", err)
		}
		if err := usage.admit(ctx, sc, 1001, actual+1000); err == nil {
			t.Error("more than the room was admitted")
		}
		return nil
	})
}
