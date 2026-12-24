// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package topology

import (
	"testing"
	"time"
)

func TestObservePathBuildsGraph(t *testing.T) {
	g := NewGraph("t1")
	at := time.Unix(100, 0)
	g.ObservePath(PathInput{
		AgentID: "agent-1", Target: "example.com", TargetIP: "93.184.216.34",
		Hops:  []string{"10.0.0.1", "10.0.0.2"},
		Links: []Link{{"10.0.0.1", "10.0.0.2"}},
	}, at)

	// agent + host(target) + 2 hops
	if g.nodeCount() != 4 {
		t.Errorf("nodes = %d, want 4", g.nodeCount())
	}
	if p := g.Traverse("agent:agent-1", "host:93.184.216.34", at); len(p) == 0 {
		t.Error("expected an agent → target path, got none")
	}
}

func TestObserveServiceEdgeAndRouting(t *testing.T) {
	g := NewGraph("t1")
	at := time.Unix(0, 0)
	g.ObserveServiceEdge(ServiceEdgeInput{Source: "checkout", Destination: "orders", DestPort: 8443, Transport: "tcp", Protocol: "http1"}, at)
	g.ObserveRouting(RoutingInput{Prefix: "192.0.2.0/24", OriginASN: 64500, PeerASN: 65000, EventType: "origin_change"}, at)

	if g.nodeCount() != 4 { // service:checkout, service:orders, as:64500, prefix:192.0.2.0/24
		t.Errorf("nodes = %d, want 4", g.nodeCount())
	}
	if g.edgeCount() != 2 { // flow + routing
		t.Errorf("edges = %d, want 2", g.edgeCount())
	}
	for _, e := range g.Latest().Edges {
		if e.Kind == EdgeFlow && e.Attributes["destination.port"] != "8443" {
			t.Errorf("flow edge attributes = %v", e.Attributes)
		}
	}
}

// A device can be read twice: over SNMP, which says its name, and as a stream,
// which carries the address alone.
func TestDeviceKeepsItsNameWhenAnotherSourceKnowsOnlyTheAddress(t *testing.T) {
	g := NewGraph("tenant-a")
	at := time.Unix(1_800_000_000, 0)
	named := DeviceInput{Address: "198.18.0.3", Name: "branch-router"}
	label := func() string { return g.nodes[deviceID(named.Address)].Label }
	g.ObserveDevice(DeviceInput{Address: named.Address}, at)
	if got := label(); got != named.Address {
		t.Fatalf("a device without a name is called %q, want its address", got)
	}
	g.ObserveDevice(named, at.Add(time.Second))
	g.ObserveDevice(DeviceInput{Address: named.Address}, at.Add(2*time.Second))
	g.ObserveDevice(DeviceInput{Address: named.Address, Name: named.Address}, at.Add(3*time.Second))
	if got := label(); got != named.Name {
		t.Fatalf("the device is called %q, want %q", got, named.Name)
	}
	g.ObserveDevice(DeviceInput{Address: named.Address, Name: "branch-router-2"}, at.Add(4*time.Second))
	if got := label(); got != "branch-router-2" {
		t.Fatalf("a renamed device is called %q", got)
	}
}
