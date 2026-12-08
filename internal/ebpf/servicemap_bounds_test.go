// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ebpf/l7"
)

func flowAt(src, dst string, port uint32, at time.Time) Flow {
	return Flow{
		TenantID: "t", Transport: "tcp", Bytes: 100, Packets: 1, Observed: at,
		Source:      Endpoint{Workload: src},
		Destination: Endpoint{Workload: dst, Port: port},
	}
}

// SCALE-003: the service map caps its live edge set (evicting least-recently-
// seen) and prunes idle edges, so a privileged agent on a busy host can't grow
// it without bound — with eviction counted, never silent.
func TestServiceMapBounds(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)

	// Cap of 3: a 5th distinct edge evicts the oldest; Len stays <= 3.
	m := NewServiceMap()
	m.SetBounds(3, 0)
	for i := 0; i < 5; i++ {
		m.Observe(flowAt("web", "dst", uint32(1000+i), base.Add(time.Duration(i)*time.Minute)))
	}
	if m.Len() != 3 {
		t.Fatalf("edge cap not enforced: Len=%d, want 3", m.Len())
	}
	if m.Evicted() != 2 {
		t.Fatalf("evicted=%d, want 2", m.Evicted())
	}

	// Idle-TTL prune: an edge not seen within the window is dropped.
	m2 := NewServiceMap()
	m2.SetBounds(0, 10*time.Minute)
	m2.Observe(flowAt("a", "b", 80, base.Add(-30*time.Minute))) // stale
	m2.Observe(flowAt("c", "d", 80, base.Add(-1*time.Minute)))  // fresh
	if pruned := m2.Prune(base); pruned != 1 {
		t.Fatalf("prune=%d, want 1", pruned)
	}
	if m2.Len() != 1 {
		t.Fatalf("after prune Len=%d, want 1", m2.Len())
	}
}

func TestServiceMapEvictionKeepsRecentlyUpdatedTenantEdges(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	m := NewServiceMap()
	m.SetBounds(2, 0)
	a := flowAt("a", "service", 80, base)
	a.TenantID = "tenant-a"
	b := flowAt("b", "service", 80, base.Add(time.Second))
	b.TenantID = "tenant-b"
	m.Observe(a)
	m.Observe(b)
	a.Observed = base.Add(2 * time.Second)
	m.Observe(a)
	c := flowAt("c", "service", 80, base.Add(3*time.Second))
	c.TenantID = "tenant-a"
	m.Observe(c)

	if m.Len() != 2 || m.Evicted() != 1 {
		t.Fatalf("bounded map: edges=%d evicted=%d", m.Len(), m.Evicted())
	}
	for _, edge := range m.Snapshot() {
		if edge.TenantID == "tenant-b" || edge.Source == "b" {
			t.Fatalf("older tenant-b edge survived instead of recently updated tenant-a edge: %+v", edge)
		}
	}
}

func TestServiceMapEvictionTracksL7UpdatesAndBoundReduction(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	m := NewServiceMap()
	a := flowAt("a", "service", 80, base)
	b := flowAt("b", "service", 80, base.Add(time.Second))
	c := flowAt("c", "service", 80, base.Add(3*time.Second))
	m.Observe(a)
	m.Observe(b)
	m.ObserveL7(L7Record{
		TenantID: a.TenantID, Source: a.Source, Destination: a.Destination, Transport: a.Transport,
		Call: l7.Call{Start: base.Add(2 * time.Second), Latency: time.Millisecond},
	})
	m.SetBounds(2, 0)
	m.Observe(c)
	var keptA, keptC bool
	for _, edge := range m.Snapshot() {
		keptA = keptA || edge.Source == "a" && edge.L7Calls == 1
		keptC = keptC || edge.Source == "c"
	}
	if !keptA || !keptC || m.Len() != 2 || m.Evicted() != 1 {
		t.Fatalf("L7 freshness eviction lost recent edges: %+v, evicted=%d", m.Snapshot(), m.Evicted())
	}
	m.SetBounds(1, 0)
	if m.Len() != 1 || m.Evicted() != 2 || m.Snapshot()[0].Source != "c" {
		t.Fatalf("reducing bound did not retain newest edge: %+v, evicted=%d", m.Snapshot(), m.Evicted())
	}
}

func BenchmarkServiceMapChurnAtCap(b *testing.B) {
	base := time.Unix(1_700_000_000, 0)
	m := NewServiceMap()
	m.SetBounds(5000, 0)
	for i := 0; i < 5000; i++ {
		m.Observe(flowAt("client", "service", uint32(i+1), base.Add(time.Duration(i)*time.Nanosecond)))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.Observe(flowAt("client", "service", uint32(i+6000), base.Add(time.Duration(i+5000)*time.Nanosecond)))
	}
}
