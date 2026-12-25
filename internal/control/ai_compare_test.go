// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"testing"

	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
)

func TestTheLongestStepOfAPath(t *testing.T) {
	hop := func(ttl int, nodes ...path.HopNode) path.Hop { return path.Hop{TTL: ttl, Nodes: nodes} }
	p := &path.Path{Hops: []path.Hop{
		hop(1, path.HopNode{IP: "10.21.0.1", Hostname: "office-a-edge", Received: 3, RTTMinMs: 0.4}),
		hop(2, path.HopNode{IP: "198.51.100.1", Received: 0, RTTMinMs: 0}), // keeps silent
		hop(3, path.HopNode{IP: "198.51.100.9", Received: 3, RTTMinMs: 31}, path.HopNode{IP: "198.51.100.10", Received: 3, RTTMinMs: 25.4}),
		hop(4, path.HopNode{IP: "203.0.113.10", Received: 3, RTTMinMs: 38}),
	}}
	step := longestStepOf(p)
	if step == nil || step.From != "office-a-edge" || step.To != "198.51.100.10" || step.Hop != 3 || step.Millis != 25 {
		t.Errorf("the longest step is %+v, want 25 ms from office-a-edge to 198.51.100.10", step)
	}
	if step := longestStepOf(&path.Path{}); step != nil {
		t.Errorf("a path without stations has the step %+v", step)
	}
}

// The question of the evaluation of v0.7.12 names two agents and one page.
func TestAComparisonNamesTwoAgentsAndOneThing(t *testing.T) {
	const question = "Why is crm.example slower from probe-a than from probe-b?"
	tests := []store.Test{{ID: "crm", Name: "CRM", Type: "http", Target: "http://crm.example"}, {ID: "shop", Name: "Shop", Type: "http", Target: "http://shop.example"}}
	agents := []store.Agent{{ID: "a", Name: "probe-a"}, {ID: "b", Name: "probe-b"}, {ID: "c", Name: "probe-c"}}
	if things := namedThings(question, tests, nil).tests; len(things) != 1 || things[0].ID != "crm" {
		t.Errorf("it is about %+v, want the CRM", things)
	}
	if places := namedThings(question, nil, agents).agentsNamed; len(places) != 2 || places[0].ID == places[1].ID || places[0].ID == "c" || places[1].ID == "c" {
		t.Errorf("it compares %+v, want probe-a and probe-b", places)
	}
}

func TestASideOfAComparisonSaysWhatIsUsual(t *testing.T) {
	o := newOffices(func(test, agent string, round *ResultView) {
		if test == "crm" && agent == probeB {
			round.Metrics["http.connect.ms"], round.DurationMs = 95, 260
		}
		if test == "shop" {
			fails(round, "i/o timeout")
		}
	})
	for _, m := range o.results("t").measurements("t") {
		side := sideOf(m, "somewhere", nil, o.now)
		switch id := m.Attributes["probectl.test.id"]; {
		case id == "crm" && m.AgentID == probeB:
			if !side.Works || !side.Slower || side.Way != 95 || side.Usual != 11 || side.Millis != 260 {
				t.Errorf("the slow side is %+v", side)
			}
		case id == "crm" && m.AgentID == probeA:
			if !side.Works || side.Slower || side.Way != 11 || side.Usual != 11 {
				t.Errorf("the usual side is %+v", side)
			}
		case id == "shop":
			if side.Works || side.Problem != "no answer in time" {
				t.Errorf("the failing side is %+v", side)
			}
		}
	}
}
