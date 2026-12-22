// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ctlplne/probectl/internal/ebpf/l7"
	ebpfv1 "github.com/ctlplne/probectl/internal/gen/probectl/ebpf/v1"
	"github.com/ctlplne/probectl/internal/l7redact"
)

// gateEmitter refuses every emit while closed, as a bus that is down.
type gateEmitter struct {
	closed   bool
	attempts int
	captureEmitter
}

func (g *gateEmitter) Emit(ctx context.Context, f []Flow, e []ServiceEdge, l7calls []L7Record) error {
	g.attempts++
	if g.closed {
		return errors.New("bus unavailable")
	}
	return g.captureEmitter.Emit(ctx, f, e, l7calls)
}

func spoolAgent(t *testing.T, dir, agentID, mode string, src Source, em Emitter) *Agent {
	t.Helper()
	cfg := &Config{TenantID: "t1", AgentID: agentID, Host: "node-1", FlushInterval: time.Hour,
		L7CaptureRedaction: mode}
	a := newAgentWith(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), src, NopEnricher{}, em)
	if dir == "" {
		return a
	}
	spool, err := openFlushSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	a.spool = spool
	return a
}

func spoolFlow(port uint32) Flow {
	return Flow{TenantID: "t1", Source: Endpoint{Address: "10.0.0.1", Port: 40000 + port},
		Destination: Endpoint{Address: "10.0.0.2", Port: port}, Transport: TransportTCP,
		NetworkType: "ipv4", Bytes: 1200, Packets: 3, Direction: "egress", State: "established",
		Observed: time.Unix(1_700_000_000, 0)}
}

func spooledNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// FX-48 (F11): a shutdown flush the bus refused was counted and lost. It is
// now kept on disk and delivered by the next start, under the running
// collector's identity, with the service map it carried.
func TestShutdownFlushTheBusRefusedIsDeliveredByTheNextStart(t *testing.T) {
	dir := t.TempDir()
	down := &gateEmitter{closed: true}
	first := spoolAgent(t, dir, "collector-a", "", &sliceSource{flows: []Flow{spoolFlow(443), spoolFlow(5432)}}, down)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := first.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if spooled, _, _ := first.FlushSpoolStats(); spooled != 1 || len(down.flows) != 0 || len(spooledNames(t, dir)) != 1 {
		t.Fatalf("the refused shutdown flush was not kept: spooled=%d files=%v", spooled, spooledNames(t, dir))
	}
	if info, err := os.Stat(filepath.Join(dir, spooledNames(t, dir)[0])); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("spooled flush is not owner-only: %v %v", info.Mode(), err)
	}

	up := &gateEmitter{}
	second := spoolAgent(t, dir, "collector-b", "", &sliceSource{}, up)
	if err := second.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(up.flows) != 2 || len(up.edges) == 0 {
		t.Fatalf("the next start delivered flows=%d edges=%d, want the kept batch", len(up.flows), len(up.edges))
	}
	for _, flow := range up.flows {
		if flow.TenantID != "t1" || flow.AgentID != "collector-b" || flow.Bytes != 1200 {
			t.Fatalf("delivered flow lost its tenant, identity or counts: %+v", flow)
		}
	}
	if _, replayed, _ := second.FlushSpoolStats(); replayed != 1 || len(spooledNames(t, dir)) != 0 {
		t.Fatalf("delivered batch still spooled: replayed=%d files=%v", replayed, spooledNames(t, dir))
	}
}

// A spooled batch replays its service map only before this process has
// published a newer one, re-minimizes L7 calls under the mode current at
// replay, keeps DNS features exact, and is refused (kept .rejected, never
// published) when it names another tenant.
func TestSpooledFlushReplayKeepsTheCurrentFloorAndTheBoundTenant(t *testing.T) {
	dns := &ebpfv1.DNSFeatures{FirstLabelEntropy: 1.5, FirstLabelLength: 3, QnameBytes: 15, NameToken: []byte{1, 2, 3}}
	call := L7Record{TenantID: "t1", AgentID: "collector-a", Source: Endpoint{Address: "10.0.0.1"},
		Destination: Endpoint{Address: "10.0.0.53", Port: 53}, Transport: "udp",
		Call: l7.Call{Protocol: l7.ProtoDNS, Method: "A", Resource: "api.example.com", Status: "NOERROR",
			Start: time.Unix(1_700_000_000, 0)}, DNS: dns}
	edge := ServiceEdge{TenantID: "t1", Source: "10.0.0.1", Destination: "10.0.0.2", DestPort: 443,
		Transport: TransportTCP, Connections: 4}
	for _, tc := range []struct {
		name               string
		mode               string
		published, foreign bool
		wantL7, wantEdges  int
	}{
		{"metadata, nothing newer out", l7redact.ModeMetadata, false, false, 1, 1},
		{"a newer map already out", l7redact.ModeMetadata, true, false, 1, 0},
		{"floor tightened to length", l7redact.ModeLength, false, false, 0, 1},
		{"another tenant's batch", l7redact.ModeMetadata, false, true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			saver, err := openFlushSpool(dir)
			if err != nil {
				t.Fatal(err)
			}
			tenant := "t1"
			if tc.foreign {
				tenant = "t2"
			}
			if err := saver.save(tenant, []Flow{spoolFlow(443)}, []ServiceEdge{edge}, []L7Record{call}); err != nil {
				t.Fatal(err)
			}
			em := &gateEmitter{}
			a := spoolAgent(t, dir, "collector-b", tc.mode, &sliceSource{}, em)
			if tc.published {
				a.publishBatches.Store(1)
			}
			a.replaySpool(context.Background())
			if len(em.l7) != tc.wantL7 || len(em.edges) != tc.wantEdges {
				t.Fatalf("replayed l7=%d edges=%d, want %d/%d", len(em.l7), len(em.edges), tc.wantL7, tc.wantEdges)
			}
			if tc.wantL7 == 1 && (!proto.Equal(em.l7[0].DNS, dns) || em.l7[0].AgentID != "collector-b") {
				t.Fatalf("replayed DNS call changed: %+v", em.l7[0])
			}
			names := spooledNames(t, dir)
			if tc.foreign {
				if len(em.flows) != 0 || len(names) != 1 || !strings.HasSuffix(names[0], ".rejected") {
					t.Fatalf("a foreign tenant's batch was not refused: flows=%d files=%v", len(em.flows), names)
				}
				return
			}
			if len(em.flows) != 1 || len(names) != 0 {
				t.Fatalf("replay did not deliver and retire the batch: flows=%d files=%v", len(em.flows), names)
			}
		})
	}
}

// While the bus stays down the batch stays spooled, and the first flush that
// reaches the bus delivers it before its own data.
func TestSpooledFlushWaitsForTheBus(t *testing.T) {
	dir := t.TempDir()
	saver, err := openFlushSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := saver.save("t1", []Flow{spoolFlow(443)}, nil, nil); err != nil {
		t.Fatal(err)
	}
	em := &gateEmitter{closed: true}
	a := spoolAgent(t, dir, "collector-a", "", &sliceSource{}, em)
	a.flush(context.Background())
	if len(spooledNames(t, dir)) != 1 || !a.PublishDegraded() {
		t.Fatalf("a refused replay lost the batch: files=%v", spooledNames(t, dir))
	}
	em.closed = false
	a.observe(spoolFlow(5432))
	a.flush(context.Background())
	if len(em.flows) != 2 || em.flows[0].Destination.Port != 443 || len(spooledNames(t, dir)) != 0 {
		t.Fatalf("the spooled batch was not delivered first: %+v files=%v", em.flows, spooledNames(t, dir))
	}
}

// A bus that is away for a while costs nothing: every flow and call observed
// meanwhile arrives once it is back, in order and once, from disk when there is
// a spool and from memory when there is not.
func TestFlushesDuringABusOutageArriveOnceItIsBack(t *testing.T) {
	for _, spooled := range []bool{true, false} {
		t.Run(map[bool]string{true: "spool on disk", false: "memory only"}[spooled], func(t *testing.T) {
			dir := ""
			if spooled {
				dir = t.TempDir()
			}
			em := &gateEmitter{}
			a := spoolAgent(t, dir, "collector-a", l7redact.ModeMetadata, &sliceSource{}, em)
			ctx := context.Background()
			call := L7Record{TenantID: "t1", AgentID: "collector-a", Source: Endpoint{Address: "10.0.0.1"},
				Destination: Endpoint{Address: "10.0.0.53", Port: 53}, Transport: "udp",
				Call: l7.Call{Protocol: l7.ProtoDNS, Method: "A", Resource: "api.example.com", Status: "NOERROR", Start: time.Unix(1_700_000_000, 0)}}
			a.observe(spoolFlow(1))
			a.flush(ctx)

			em.closed, em.attempts = true, 0
			for port := uint32(2); port <= 4; port++ {
				a.observe(spoolFlow(port))
				a.agg.ObserveL7(call)
				a.flush(ctx)
			}
			if em.attempts != 3 {
				t.Fatalf("%d attempts in 3 flushes; each waits for the absent bus", em.attempts)
			}
			if !a.PublishDegraded() {
				t.Fatal("the agent does not say it cannot deliver")
			}

			em.closed = false
			a.observe(spoolFlow(5))
			a.flush(ctx)
			var ports []uint32
			for _, flow := range em.flows {
				ports = append(ports, flow.Destination.Port)
			}
			if want := []uint32{1, 2, 3, 4, 5}; !slices.Equal(ports, want) || len(em.l7) != 3 {
				t.Fatalf("delivered flows %v and %d calls, want %v and 3", ports, len(em.l7), want)
			}
			if a.PublishDegraded() || a.agg.Stats().Dropped != 0 {
				t.Fatalf("after the outage: degraded=%t dropped=%d", a.PublishDegraded(), a.agg.Stats().Dropped)
			}
			if spooled && len(spooledNames(t, dir)) != 0 {
				t.Fatalf("delivered batches still on disk: %v", spooledNames(t, dir))
			}
		})
	}
}

// During a long outage memory stays bounded, the loss is counted, and a full
// queue does not make the agent hammer the absent bus.
func TestALongOutageIsBoundedAndCounted(t *testing.T) {
	em := &gateEmitter{closed: true}
	a := spoolAgent(t, "", "collector-a", "", &sliceSource{}, em)
	ctx := context.Background()
	for i := range maxPendingFlows + 100 {
		a.observe(spoolFlow(uint32(i%60000) + 1))
		a.flushIfFull(ctx)
	}
	if em.attempts != 1 {
		t.Fatalf("%d attempts before the next tick, want one", em.attempts)
	}
	if got := a.agg.Stats(); got.Dropped != 100 || got.FlowQueueFull != 100 {
		t.Fatalf("dropped=%d queue=%d, want the 100 newest counted", got.Dropped, got.FlowQueueFull)
	}
	em.closed = false
	a.flush(ctx)
	if len(em.flows) != maxPendingFlows {
		t.Fatalf("%d flows delivered, want %d", len(em.flows), maxPendingFlows)
	}
}
