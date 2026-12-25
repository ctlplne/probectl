// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package topology

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const shop, archive = "203.0.113.10", "192.0.2.20"

// trace folds one trace into the map: the hops in order, each linked to the next one.
func trace(s *MemoryStore, agent, to string, at time.Time, hops ...string) {
	in := PathInput{AgentID: agent, AgentName: strings.ToUpper(agent), Target: "name of " + to, TargetIP: to, Hops: hops}
	for i := 1; i < len(hops); i++ {
		in.Links = append(in.Links, Link{From: hops[i-1], To: hops[i]})
	}
	s.ObservePath("t1", in, at)
}

// fails says in one line for each path what happens to it when an element fails.
func fails(t *testing.T, s Store, target string, at time.Time) []string {
	t.Helper()
	imp, err := Simulate(s, "t1", target, at, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range append(imp.BrokenPaths, imp.ReroutedPaths...) {
		line := p.Status + ": " + strings.Join(p.Route, " ")
		if p.AltRoute != nil {
			line += ", or " + strings.Join(p.AltRoute, " ")
		}
		out = append(out, line)
	}
	return out
}

func expectFails(t *testing.T, s Store, target string, want ...string) {
	t.Helper()
	if got := fails(t, s, target, time.Time{}); !slices.Equal(got, want) {
		t.Errorf("when %s fails:\n got %s\nwant %s", target, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// Two sites share a router. A route put together from both traces is one that nobody takes.
func TestWhatIfNamesOnlyPathsThatWereTraced(t *testing.T) {
	s := NewMemoryStore()
	trace(s, "hq", shop, watT, "10.0.1.1", "10.0.9.9", shop)
	trace(s, "branch", archive, watT, "10.0.2.1", "10.0.9.9", archive)
	expectFails(t, s, "hop:10.0.9.9",
		"broken: agent:branch hop:10.0.2.1 hop:10.0.9.9 hop:"+archive+" host:"+archive,
		"broken: agent:hq hop:10.0.1.1 hop:10.0.9.9 hop:"+shop+" host:"+shop)
	expectFails(t, s, "host:"+shop, "broken: agent:hq hop:10.0.1.1 hop:10.0.9.9 hop:"+shop+" host:"+shop)
	if label := s.Latest("t1").Nodes[0]; label.ID != "agent:branch" || label.Label != "BRANCH" {
		t.Errorf("the agent goes by %+v", label)
	}
}

// After the route moved, the new way counts, and the old one is what is left when the new one fails.
func TestWhatIfFollowsARouteThatMoved(t *testing.T) {
	s := NewMemoryStore()
	at := watT
	next := func(hops ...string) { at = at.Add(time.Minute); trace(s, "hq", shop, at, hops...) }
	for range 5 {
		next("10.0.1.1", "10.0.10.1", shop)
	}
	before := at
	for range recentRounds {
		next("10.0.1.1", "10.0.20.1", "10.0.21.1", shop)
	}
	old := "agent:hq hop:10.0.1.1 hop:10.0.10.1 hop:" + shop + " host:" + shop
	expectFails(t, s, "hop:10.0.20.1", "rerouted: agent:hq hop:10.0.1.1 hop:10.0.20.1 hop:10.0.21.1 hop:"+shop+" host:"+shop+", or "+old)
	expectFails(t, s, "hop:10.0.10.1") // nothing goes there any more
	if got := fails(t, s, "hop:10.0.10.1", before); !slices.Equal(got, []string{"broken: " + old}) {
		t.Errorf("before it moved: %q", got)
	}
}

// One branch of several fails: the flows on it move to the others. It is on the way, short or not.
func TestWhatIfSeesEveryBranchOfAPath(t *testing.T) {
	s := NewMemoryStore()
	s.ObservePath("t1", PathInput{AgentID: "hq", TargetIP: shop, Hops: []string{"10.0.1.1", "10.0.2.1", "10.0.3.1", "10.0.3.2", shop},
		Links: []Link{{"10.0.1.1", "10.0.2.1"}, {"10.0.2.1", shop}, {"10.0.1.1", "10.0.3.1"}, {"10.0.3.1", "10.0.3.2"}, {"10.0.3.2", shop}}}, watT)
	end := " hop:" + shop + " host:" + shop
	expectFails(t, s, "hop:10.0.3.1",
		"rerouted: agent:hq hop:10.0.1.1 hop:10.0.3.1 hop:10.0.3.2"+end+", or agent:hq hop:10.0.1.1 hop:10.0.2.1"+end)
	expectFails(t, s, EdgeID("hop:10.0.1.1", EdgePath, "hop:10.0.2.1"),
		"rerouted: agent:hq hop:10.0.1.1 hop:10.0.2.1"+end+", or agent:hq hop:10.0.1.1 hop:10.0.3.1 hop:10.0.3.2"+end)
}

// A hop that does not answer leaves a gap. What lies behind the gap is on the way all the same.
func TestWhatIfLooksBehindASilentHop(t *testing.T) {
	s := NewMemoryStore()
	s.ObservePath("t1", PathInput{AgentID: "hq", TargetIP: shop, Hops: []string{"10.0.1.1", "", "10.0.3.1", shop},
		Links: []Link{{"10.0.3.1", shop}}}, watT)
	expectFails(t, s, "hop:10.0.3.1", "broken: agent:hq hop:10.0.3.1 hop:"+shop+" host:"+shop)
}

// "What if this router fails?" is asked of the router, and the paths know only its addresses.
func TestWhatIfARouterTakesItsAddressesWithIt(t *testing.T) {
	s := NewMemoryStore()
	trace(s, "hq", shop, watT, "10.0.1.1", "10.0.9.9", shop)
	s.observeDevice("t1", DeviceInput{Address: "192.0.2.250", Name: "edge", InterfaceIPs: []string{"10.0.9.9", "10.0.8.8"}}, watT)
	expectFails(t, s, "device:192.0.2.250", "broken: agent:hq hop:10.0.1.1 hop:10.0.9.9 hop:"+shop+" host:"+shop)
	imp, err := Simulate(s, "t1", "device:192.0.2.250", time.Time{}, nil)
	if err != nil || !slices.Equal(imp.Disconnected, []string{"hop:" + shop, "host:" + shop}) {
		t.Errorf("cut off: %v, %v", imp.Disconnected, err)
	}
}

// The ways are bounded and forgotten like the rest of the map.
func TestWaysAreBoundedAndForgotten(t *testing.T) {
	s := NewMemoryStoreWithBounds(Bounds{MaxNodes: 6, MaxEdges: 100})
	for i, agent := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		trace(s, agent, shop, watT.Add(time.Duration(i)*time.Minute), shop)
	}
	g := s.graph("t1")
	if len(g.ways) != 6 || g.ways[step{"agent:a", "host:" + shop}] != nil || g.ways[step{"agent:h", "host:" + shop}] == nil {
		t.Errorf("%d ways are kept, and the oldest went first: %v", len(g.ways), g.ways)
	}
	trace(s, "h", shop, watT, "10.9.9.9", shop) // a trace that comes late says nothing new
	if got := g.ways[step{"agent:h", "host:" + shop}]; len(got.rounds) != 1 || !got.first.Equal(watT) {
		t.Errorf("a late trace changed the way: %+v", got)
	}
	s.PruneTenantBefore("t1", watT.Add(7*time.Minute))
	if len(g.ways) != 1 {
		t.Errorf("%d ways are left after the retention", len(g.ways))
	}
}
