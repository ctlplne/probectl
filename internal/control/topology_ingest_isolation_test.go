// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/topology"
)

func t6Log() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestTopologyConsumerRunRequiresTenantBinding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewTopologyConsumer(bus.NewMemory(), topology.NewMemoryStore(), t6Log())
	if err := c.Run(ctx); err == nil || !strings.Contains(err.Error(), "tenant binding required") {
		t.Fatalf("topology consumer must fail closed without identity binding: %v", err)
	}
}

// okBinding is a fake TenantBinding that VERIFIES anything — so the test proves
// the edges-only rejection comes from the missing agent identity (TENANT-006),
// not from a binding that happens to fail.
type okBinding struct{}

func (okBinding) Verify(_ context.Context, _, _ string) error { return nil }

// TENANT-006 red-team: an edges-only eBPF batch carries no agent id, so its
// tenant claim is unverifiable. With registry verification active (binding set,
// as in production), such a batch must be REJECTED fail-closed — a credential
// holder cannot forge a foreign tenant onto the pooled topology/eBPF planes via
// the edges-only path. A normal flows+edges batch still stores.
func TestEdgesOnlyEBPFBatchRejectedFailClosed(t *testing.T) {
	ctx := context.Background()
	topoStore := topology.NewMemoryStore()
	edges := ebpfstore.NewMemory()
	tc := NewTopologyConsumer(nil, topoStore, t6Log()).
		WithEBPFStore(edges).
		WithTenantBinding(okBinding{}) // production verification active

	// Forged edges-only batch: a foreign tenant on edges, no flows/agent.
	forged := &ebpfv1.FlowBatch{Edges: []*ebpfv1.ServiceEdge{{
		TenantId: "victim-tenant", Source: "evil", Destination: "svc-secret",
		DestinationPort: 443, L7Protocol: "http",
	}}}
	raw, err := proto.Marshal(forged)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := tc.handleEBPF(ctx, bus.Message{Value: raw}); err != nil {
		t.Fatalf("handleEBPF: %v", err)
	}

	// Nothing for the forged tenant landed — in the durable store nor the graph.
	if got, _ := edges.TopEdges(ctx, "victim-tenant", ebpfstore.EdgeQuery{}); len(got) != 0 {
		t.Fatalf("forged edges-only batch stored %d edges (CROSS-TENANT WRITE INJECTION)", len(got))
	}
	if snap := topoStore.Latest("victim-tenant"); len(snap.Edges) != 0 {
		t.Fatalf("forged edges-only batch wrote %d topology edges (injection)", len(snap.Edges))
	}

	// A legitimate flows+edges batch (the agent identity is present and
	// verifies) still stores normally — the rule rejects only the spoof shape.
	legit := &ebpfv1.FlowBatch{
		Flows: []*ebpfv1.Flow{{TenantId: "real-tenant", AgentId: "agent-1"}},
		Edges: []*ebpfv1.ServiceEdge{{TenantId: "real-tenant", Source: "a", Destination: "b",
			DestinationPort: 80, L7Protocol: "http"}},
	}
	rawLegit, _ := proto.Marshal(legit)
	if err := tc.handleEBPF(ctx, bus.Message{Value: rawLegit}); err != nil {
		t.Fatalf("handleEBPF legit: %v", err)
	}
	got, _ := edges.TopEdges(ctx, "real-tenant", ebpfstore.EdgeQuery{})
	if len(got) != 1 {
		t.Fatalf("legit flows+edges batch stored %d edges, want 1", len(got))
	}
	// The stored edge names the verified agent that observed it, not the
	// workload at the edge's source.
	if got[0].AgentID != "agent-1" || got[0].SrcWorkload != "a" {
		t.Fatalf("stored edge agent=%q source=%q, want the observing agent agent-1 and source a", got[0].AgentID, got[0].SrcWorkload)
	}
}

// oneAgentBinding knows a single registered agent, like the real registry.
type oneAgentBinding struct{ tenant, agent string }

func (b oneAgentBinding) Verify(_ context.Context, tenant, agent string) error {
	if tenant != b.tenant || agent != b.agent {
		return pipeline.ErrTenantNotBound
	}
	return nil
}

// DPR-1104: a record that holds only service edges is stored when it names a
// registered agent of its tenant, and refused in every other case.
func TestEdgesOnlyBatchIsVerifiedByTheAgentItNames(t *testing.T) {
	edge := func(tenant string) []*ebpfv1.ServiceEdge {
		return []*ebpfv1.ServiceEdge{{TenantId: tenant, Source: "api", Destination: "db", DestinationPort: 5432}}
	}
	for name, tc := range map[string]struct {
		batch  *ebpfv1.FlowBatch
		lane   string
		stored string // the tenant that ends up with the edge, "" = nobody
	}{
		"registered agent":            {batch: &ebpfv1.FlowBatch{TenantId: "tenant-a", AgentId: "agent-1", Edges: edge("tenant-a")}, stored: "tenant-a"},
		"another tenant's agent":      {batch: &ebpfv1.FlowBatch{TenantId: "tenant-b", AgentId: "agent-1", Edges: edge("tenant-b")}},
		"unregistered agent":          {batch: &ebpfv1.FlowBatch{TenantId: "tenant-a", AgentId: "agent-9", Edges: edge("tenant-a")}},
		"edges for a foreign tenant":  {batch: &ebpfv1.FlowBatch{TenantId: "tenant-a", AgentId: "agent-1", Edges: edge("tenant-b")}},
		"no tenant named":             {batch: &ebpfv1.FlowBatch{AgentId: "agent-1", Edges: edge("tenant-a")}},
		"no agent named":              {batch: &ebpfv1.FlowBatch{TenantId: "tenant-a", Edges: edge("tenant-a")}},
		"flow names another agent":    {batch: &ebpfv1.FlowBatch{TenantId: "tenant-a", AgentId: "agent-1", Edges: edge("tenant-a"), Flows: []*ebpfv1.Flow{{TenantId: "tenant-a", AgentId: "agent-2"}}}},
		"own lane, claims another":    {batch: &ebpfv1.FlowBatch{TenantId: "tenant-b", AgentId: "agent-1", Edges: edge("tenant-b")}, lane: "tenant-a", stored: "tenant-a"},
		"own lane, no agent named":    {batch: &ebpfv1.FlowBatch{Edges: edge("tenant-a")}, lane: "tenant-a"},
		"own lane, a foreign agent":   {batch: &ebpfv1.FlowBatch{TenantId: "tenant-b", AgentId: "agent-1", Edges: edge("tenant-b")}, lane: "tenant-b"},
		"older agent, flow and edges": {batch: &ebpfv1.FlowBatch{Edges: edge("tenant-a"), Flows: []*ebpfv1.Flow{{TenantId: "tenant-a", AgentId: "agent-1"}}}, stored: "tenant-a"},
	} {
		t.Run(name, func(t *testing.T) {
			store := ebpfstore.NewMemory()
			consumer := NewTopologyConsumer(nil, topology.NewMemoryStore(), t6Log()).WithEBPFStore(store).
				WithTenantBinding(oneAgentBinding{tenant: "tenant-a", agent: "agent-1"})
			raw, err := proto.Marshal(tc.batch)
			if err != nil {
				t.Fatal(err)
			}
			if err := consumer.handleEBPFLane(t.Context(), bus.Message{Value: raw}, tc.lane); err != nil {
				t.Fatal(err)
			}
			for _, tenant := range []string{"tenant-a", "tenant-b"} {
				got, err := store.TopEdges(t.Context(), tenant, ebpfstore.EdgeQuery{})
				if err != nil {
					t.Fatal(err)
				}
				want := 0
				if tenant == tc.stored {
					want = 1
				}
				if len(got) != want || (want == 1 && got[0].AgentID != "agent-1") {
					t.Fatalf("%s holds %+v, want %d edge(s) from agent-1", tenant, got, want)
				}
			}
		})
	}
}
