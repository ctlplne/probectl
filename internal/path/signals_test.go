// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package path

import (
	"reflect"
	"testing"
)

// signalPath is a full-visibility round from the control plane to 203.0.113.9
// through two routers, with the probes sent as EF and the routers' quotes
// saying what they received.
func signalPath(seen1, seen2 uint8, mtu *MTUResult) *Path {
	ef := uint8(46)
	tos := func(dscp uint8) *uint8 { v := dscp << 2; return &v }
	p := &Path{TargetIP: "203.0.113.9", Mode: "icmp", Vantage: VantageControlPlane, TraceCount: 3,
		DestinationReached: true, ProbeDSCP: &ef, MTU: mtu,
		MeasurementFidelity: &MeasurementFidelity{Version: 1, ProbeTransport: "icmp", AcquisitionMode: "raw_icmp",
			TimingSource: "application_monotonic", HopVisibility: "full"}}
	p.Hops = []Hop{
		{TTL: 1, Nodes: []HopNode{{IP: "192.0.2.1", Received: 3, RTTMinMs: 1, RTTMaxMs: 2, QuotedTOS: tos(seen1)}}},
		{TTL: 2, Nodes: []HopNode{{IP: "192.0.2.2", Received: 3, RTTMinMs: 3, RTTMaxMs: 4, QuotedTOS: tos(seen2)}}},
		{TTL: 3, Nodes: []HopNode{{IP: "203.0.113.9", Received: 3, RTTMinMs: 5, RTTMaxMs: 6}}},
	}
	p.Links = []Link{{TTL: 1, From: "192.0.2.1", To: "192.0.2.2"}, {TTL: 2, From: "192.0.2.2", To: "203.0.113.9"}}
	return p
}

func changeRoundOf(t *testing.T, p *Path) ChangeRound {
	t.Helper()
	r, ok := NewChangeRound(p, nil)
	if !ok {
		t.Fatal("a complete round could not take part in change detection")
	}
	return r
}

func TestChangeRoundsCarryWhatTheQuotesAndMTUProbeSaw(t *testing.T) {
	r := changeRoundOf(t, signalPath(46, 0, &MTUResult{Bytes: 1400, Reached: true}))
	if !reflect.DeepEqual(r.Remark, &ChangeRemark{Sent: 46, Remarked: true, TTL: 2, Seen: 0}) {
		t.Fatalf("remark = %+v", r.Remark)
	}
	if !reflect.DeepEqual(r.MTU, &ChangeMTU{Bytes: 1400}) {
		t.Fatalf("mtu = %+v", r.MTU)
	}
	kept := changeRoundOf(t, signalPath(46, 46, &MTUResult{Reached: false}))
	if !reflect.DeepEqual(kept.Remark, &ChangeRemark{Sent: 46}) || !reflect.DeepEqual(kept.MTU, &ChangeMTU{}) {
		t.Fatalf("kept marking %+v, unanswered MTU %+v", kept.Remark, kept.MTU)
	}
	// No probe DSCP, or no quote, is no evidence either way; nor is no MTU probe.
	unmarked := signalPath(46, 46, nil)
	unmarked.ProbeDSCP = nil
	if r := changeRoundOf(t, unmarked); r.Remark != nil || r.MTU != nil {
		t.Fatalf("evidence without a probe DSCP or MTU probe: %+v %+v", r.Remark, r.MTU)
	}
	unquoted := signalPath(46, 46, nil)
	unquoted.Hops[0].Nodes[0].QuotedTOS, unquoted.Hops[1].Nodes[0].QuotedTOS = nil, nil
	if r := changeRoundOf(t, unquoted); r.Remark != nil {
		t.Fatalf("remark evidence without a quote: %+v", r.Remark)
	}
}

func TestDSCPAndMTUChangesNeedTwoRoundsThatAgree(t *testing.T) {
	kept := changeRoundOf(t, signalPath(46, 46, &MTUResult{Bytes: 1500, Reached: true}))
	bleached := changeRoundOf(t, signalPath(46, 0, &MTUResult{Bytes: 1400, Reached: true}))
	out := ConfirmChanges(kept, bleached, bleached, 10)
	if !reflect.DeepEqual(out.DSCP, &DSCPChange{Sent: 46, Before: 46, After: 0, TTL: 2}) || !out.DSCP.Degraded() {
		t.Fatalf("re-marking that started = %+v", out.DSCP)
	}
	if !reflect.DeepEqual(out.MTU, &MTUChange{Before: 1500, After: 1400}) || !out.MTU.Degraded() {
		t.Fatalf("MTU drop = %+v", out.MTU)
	}
	if out.Empty() || out.RouteChanged() || !out.Degraded() {
		t.Fatalf("empty %v route %v degraded %v", out.Empty(), out.RouteChanged(), out.Degraded())
	}
	// Getting better is a confirmed change too, but not a degradation.
	back := ConfirmChanges(bleached, kept, kept, 10)
	if back.DSCP == nil || back.DSCP.Degraded() || back.MTU == nil || back.MTU.Degraded() || back.Degraded() {
		t.Fatalf("recovery = %+v %+v", back.DSCP, back.MTU)
	}
	// One round alone, or two rounds that disagree, confirm nothing.
	if out := ConfirmChanges(kept, bleached, kept, 10); !out.Empty() {
		t.Fatalf("a transient change was confirmed: %+v", out)
	}
	other := changeRoundOf(t, signalPath(46, 8, &MTUResult{Bytes: 1380, Reached: true}))
	if out := ConfirmChanges(kept, bleached, other, 10); out.DSCP != nil || out.MTU != nil {
		t.Fatalf("disagreeing rounds were confirmed: %+v", out)
	}
	// A black hole: large probes stop getting through.
	hole := changeRoundOf(t, signalPath(46, 46, &MTUResult{Reached: false}))
	if out := ConfirmChanges(kept, hole, hole, 10); !reflect.DeepEqual(out.MTU, &MTUChange{Before: 1500, After: 0}) {
		t.Fatalf("black hole = %+v", out.MTU)
	}
	// A round without the evidence never confirms a change in it.
	bare := changeRoundOf(t, signalPath(46, 46, nil))
	if out := ConfirmChanges(bare, hole, hole, 10); out.MTU != nil {
		t.Fatalf("MTU change confirmed against a round with no MTU probe: %+v", out.MTU)
	}
}

func TestRoutingLoopsFollowTheGraphsRule(t *testing.T) {
	path := func(hops [][]string, links []Link) *Path {
		p := &Path{TargetIP: "203.0.113.9", Links: links}
		for i, ips := range hops {
			hop := Hop{TTL: i + 1}
			for _, ip := range ips {
				hop.Nodes = append(hop.Nodes, HopNode{IP: ip, Received: 1})
			}
			p.Hops = append(p.Hops, hop)
		}
		return p
	}
	link := func(ttl int, from, to string) Link { return Link{TTL: ttl, From: from, To: to} }
	// A route that comes back to 10.0.0.1 two hops later, links joining it.
	loop := path([][]string{{"10.0.0.1"}, {"10.0.0.2"}, {"10.0.0.1"}, {"10.0.0.2"}},
		[]Link{link(1, "10.0.0.1", "10.0.0.2"), link(2, "10.0.0.2", "10.0.0.1"), link(3, "10.0.0.1", "10.0.0.2")})
	if got := RoutingLoops(loop); !reflect.DeepEqual(got, []RoutingLoop{
		{IP: "10.0.0.1", TTLs: []int{1, 3}}, {IP: "10.0.0.2", TTLs: []int{2, 4}},
	}) {
		t.Fatalf("loop = %+v", got)
	}
	// A router answering two adjacent hops is not a loop.
	if got := RoutingLoops(path([][]string{{"10.0.0.1"}, {"10.0.0.1"}, {"203.0.113.9"}}, nil)); got != nil {
		t.Fatalf("adjacent repeat = %+v", got)
	}
	// Unequal equal-cost branches meet one router at two distances; the
	// links do not lead from the first visit to the second.
	ecmp := path([][]string{{"10.0.0.1"}, {"10.0.0.2", "10.0.0.3"}, {"10.0.0.4", "10.0.0.5"}, {"10.0.0.3"}},
		[]Link{link(1, "10.0.0.1", "10.0.0.2"), link(1, "10.0.0.1", "10.0.0.3"), link(2, "10.0.0.3", "10.0.0.5"),
			link(2, "10.0.0.2", "10.0.0.4"), link(3, "10.0.0.4", "10.0.0.3")})
	if got := RoutingLoops(ecmp); got != nil {
		t.Fatalf("ECMP branches = %+v", got)
	}
	// Without links, one responder at every hop between makes it a loop; two
	// responders anywhere between do not.
	if got := RoutingLoops(path([][]string{{"10.0.0.1"}, {"10.0.0.2"}, {"10.0.0.1"}}, nil)); len(got) != 1 {
		t.Fatalf("single-file loop = %+v", got)
	}
	if got := RoutingLoops(path([][]string{{"10.0.0.1"}, {"10.0.0.2", "10.0.0.3"}, {"10.0.0.1"}}, nil)); got != nil {
		t.Fatalf("branching repeat = %+v", got)
	}
	// The target answering twice is not a loop.
	if got := RoutingLoops(path([][]string{{"203.0.113.9"}, {"10.0.0.2"}, {"203.0.113.9"}}, nil)); got != nil {
		t.Fatalf("target = %+v", got)
	}
}
