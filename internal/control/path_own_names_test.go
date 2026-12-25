// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/topology"
)

// The routers of a company's own network used to stand on a path as bare addresses, although the
// console knew them by name from polling them (DPR-1337).
func TestOwnStationsOfAPathHaveTheNamesTheTenantGaveThem(t *testing.T) {
	topo := topology.NewMemoryStore()
	see := func(tenant string, device topology.DeviceInput) {
		t.Helper()
		graph, err := topo.ForTenant(tenant)
		if err != nil {
			t.Fatal(err)
		}
		device.Source, device.IfIndex, device.IfName = "snmp", 1, "ge-0/0/1"
		graph.ObserveDevice(device, time.Now())
	}
	see("mine", topology.DeviceInput{Address: "10.255.0.1", Name: "office-b-edge", InterfaceIPs: []string{"10.22.0.1", "10.99.0.2"}})
	see("mine", topology.DeviceInput{Address: "10.255.0.2", Name: "dc-core", InterfaceIPs: []string{"10.20.0.1", "10.99.0.2"}}) // both claim 10.99.0.2
	see("neighbor", topology.DeviceInput{Address: "10.255.0.1", Name: "their-router", InterfaceIPs: []string{"10.22.0.1", "10.33.0.1"}})
	srv := testServer(fakePinger{})
	srv.WithTopology(topo)

	trace := func() *path.Path {
		p := &path.Path{}
		for i, ip := range []string{"10.22.0.1", "10.99.0.2", "203.0.113.7", "8.8.8.8", "10.33.0.1", "::ffff:10.20.0.1"} {
			p.Hops = append(p.Hops, path.Hop{TTL: i + 1, Nodes: []path.HopNode{{IP: ip}}})
		}
		return p
	}
	names := func(p *path.Path) (out []string) {
		for _, hop := range p.Hops {
			out = append(out, hop.Nodes[0].Hostname)
		}
		return out
	}
	mine := trace()
	srv.nameHops(t.Context(), "mine", mine)
	want := []string{"office-b-edge", "", "", "", "", "dc-core"}
	for i, name := range names(mine) {
		if name != want[i] {
			t.Errorf("station %d (%s) is called %q, want %q", i+1, mine.Hops[i].Nodes[0].IP, name, want[i])
		}
	}
	nobodys := trace()
	srv.nameHops(t.Context(), "", nobodys)
	for i, name := range names(nobodys) {
		if name != "" {
			t.Errorf("without a tenant station %d is called %q", i+1, name)
		}
	}
}
