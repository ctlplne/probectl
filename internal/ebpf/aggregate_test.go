// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import "testing"

func TestAggregatorDrainAndDrops(t *testing.T) {
	a := NewAggregator()
	flow := Flow{TenantID: "t1", Source: Endpoint{Workload: "api"}, Destination: Endpoint{Workload: "db", Port: 443}, Transport: "tcp"}
	a.Record(flow)
	a.ObserveEdge(flow)
	a.Record(flow)
	a.ObserveEdge(flow)
	a.recordDrops(3)
	a.RecordDropStats(DropStats{L4RingBufferFull: 2, L7ActiveReadFailures: 1, L7ScopeSyncFailures: 1})

	flows, edges := a.Drain()
	if len(flows) != 2 {
		t.Fatalf("drained flows = %d, want 2", len(flows))
	}
	if len(edges) != 1 || edges[0].Connections != 2 {
		t.Fatalf("edges = %+v, want one edge with conns=2", edges)
	}

	// Drain clears pending flows but the service map is cumulative.
	flows2, edges2 := a.Drain()
	if len(flows2) != 0 {
		t.Errorf("second drain flows = %d, want 0", len(flows2))
	}
	if len(edges2) != 1 {
		t.Errorf("service map should persist across drains, got %d edges", len(edges2))
	}

	if st := a.Stats(); st.Observed != 2 || st.Dropped != 7 || st.Edges != 1 || st.Other != 3 || st.L4RingBufferFull != 2 || st.L7ActiveReadFailures != 1 || st.L7ScopeSyncFailures != 1 {
		t.Errorf("stats = %+v, want observed=2 dropped=7 edges=1 other=3 l4_ring=2 active_reads=1 scope_sync=1", st)
	}
}

func TestAggregatorBoundsPendingObservationsAndKeepsTenantEdges(t *testing.T) {
	const flowLimit, l7Limit = 8192, 4096
	a := NewAggregator()
	for i := 0; i < flowLimit+2; i++ {
		tenant := "tenant-a"
		if i%2 == 1 {
			tenant = "tenant-b"
		}
		flow := Flow{TenantID: tenant, Source: Endpoint{Workload: "api"}, Destination: Endpoint{Workload: "db", Port: 443}, Transport: "tcp"}
		a.Record(flow)
		a.ObserveEdge(flow)
	}
	flows, edges := a.Drain()
	if len(flows) != flowLimit || len(edges) != 2 || edges[0].TenantID == edges[1].TenantID {
		t.Fatalf("pending flow bound or tenant-separated service map failed: flows=%d edges=%+v", len(flows), edges)
	}
	for i := 0; i < l7Limit+1; i++ {
		a.ObserveL7(L7Record{TenantID: "tenant-a", Source: Endpoint{Workload: "api"}, Destination: Endpoint{Workload: "db", Port: 8080}, Transport: "tcp"})
	}
	if got := len(a.DrainL7()); got != l7Limit {
		t.Fatalf("pending L7 bound failed: got %d, want %d", got, l7Limit)
	}
	var calls uint64
	for _, edge := range a.ServiceMap().Snapshot() {
		if edge.DestPort == 8080 {
			calls = edge.L7Calls
		}
	}
	if calls != l7Limit+1 {
		t.Fatalf("service aggregation lost dropped raw L7 records: got %d", calls)
	}
	if st := a.Stats(); st.Observed != flowLimit+2 || st.L7Observed != l7Limit+1 || st.Dropped != 3 || st.FlowQueueFull != 2 || st.L7QueueFull != 1 {
		t.Fatalf("queue loss was not accounted: %+v", st)
	}
}
