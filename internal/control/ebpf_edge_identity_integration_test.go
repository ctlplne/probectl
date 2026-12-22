//go:build integration

// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/ebpf"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store/ebpfstore"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/topology"
)

// DPR-1104: a busy host sends its whole service map every flush, usually with
// few new flows beside it, so the map leaves as several records of edges alone.
// Through a real Kafka, the real agent registry and ClickHouse, every link now
// reaches the tenant's service map. A second tenant's agent sends its own at the
// same time and neither sees the other's, and a record that names one tenant
// with the other's agent is refused.
func TestBusyHostKeepsEveryServiceLinkRealStack(t *testing.T) {
	brokers, storeURL := testsupport.KafkaBrokers(), os.Getenv("PROBECTL_EBPFSTORE_URL")
	if len(brokers) == 0 || storeURL == "" {
		testsupport.SkipOrFatal(t, "PROBECTL_TEST_KAFKA and PROBECTL_EBPFSTORE_URL are needed for the service-map receipt")
	}
	srv, db := setupAPIServerWithLatest(t, nil)
	tenantA, tenantB := freshTenant(t, db, "edges-a"), freshTenant(t, db, "edges-b")
	agentA, agentB := registerD43Agent(t, db, tenantA), registerD43Agent(t, db, tenantB)

	store, err := ebpfstore.NewClickHouseWithClient(storeURL, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, tenant := range []string{tenantA, tenantB} {
			_, _ = store.DeleteTenant(context.Background(), tenant)
		}
	})
	h := srv.WithEBPFStore(store).Handler()
	b, err := bus.NewKafka(brokers, 0, kgo.AllowAutoTopicCreation())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	consumer := NewTopologyConsumer(b, topology.NewMemoryStore(), quietLog()).WithEBPFStore(store).
		WithTenantBinding(pipeline.NewRegistryBinding(db.Pool()))
	go func() { done <- consumer.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })

	const links = 600
	send := func(tenant, agent, name string) {
		t.Helper()
		edges := make([]ebpf.ServiceEdge, links)
		for i := range edges {
			edges[i] = ebpf.ServiceEdge{TenantID: tenant, Source: name, Destination: fmt.Sprintf("%s-backend-%03d", name, i), DestPort: 443, Transport: "tcp", Connections: 1}
		}
		flows := []ebpf.Flow{{TenantID: tenant, AgentID: agent, Host: "node", Transport: "tcp",
			Source: ebpf.Endpoint{Address: "10.9.0.1", Workload: name}, Destination: ebpf.Endpoint{Address: "10.9.0.2", Port: 443}}}
		if err := ebpf.NewBusEmitter(b, tenant).WithAgentID(agent).WithMaxBatchBytes(4096).Emit(ctx, flows, edges, nil); err != nil {
			t.Fatal(err)
		}
	}
	send(tenantA, agentA, "checkout")
	send(tenantB, agentB, "billing")
	forged, err := proto.Marshal(&ebpfv1.FlowBatch{TenantId: tenantB, AgentId: agentA,
		Edges: []*ebpfv1.ServiceEdge{{TenantId: tenantB, Source: "forged", Destination: "billing", DestinationPort: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(ctx, bus.EBPFFlowsTopic, bus.TenantKey(tenantB, agentA), forged); err != nil {
		t.Fatal(err)
	}
	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	sources := func(tenant string) map[string]int {
		t.Helper()
		rec := apiReq(t, h, http.MethodGet, "/v1/ebpf/service-map?limit=1000", tenant, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("service map = %d %s", rec.Code, rec.Body)
		}
		var out struct {
			Items []struct {
				Source string `json:"source"`
			} `json:"items"`
		}
		mustJSON(t, rec, &out)
		n := map[string]int{}
		for _, e := range out.Items {
			n[e.Source]++
		}
		return n
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		a, bb := sources(tenantA), sources(tenantB)
		if a["checkout"] == links && bb["billing"] == links {
			if len(a) != 1 || len(bb) != 1 {
				t.Fatalf("a service map holds links that are not its own: %v / %v", a, bb)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("service maps hold %v and %v, want %d links each", a, bb, links)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
