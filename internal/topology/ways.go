// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package topology

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// The map merges every trace into one graph. A route that is read back from there can be one that nobody
// takes: one agent reaches a router, another agent's trace goes on from it, and no trace ever joined the two.
// So the graph also keeps, for each agent and target, the steps of its newest traces.

// recentRounds is how many traces of an agent to a target say which way it goes now. One is too few: a router
// that skips an answer would drop out of the way, and one flow of several shows one branch of several.
const recentRounds = 3

type step struct{ from, to string }

// way is what one agent saw on its way to one target. A round's steps are never changed, so a snapshot shares them.
type way struct {
	from, to    string // the agent's node and the target's
	first, last time.Time
	rounds      [][]step // the newest first; empty in a snapshot of the past
}

// noteWay keeps the steps of one trace. Traces can come out of order; an older one says nothing new.
func (g *Graph) noteWay(from, to string, steps []step, at time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := step{from, to}
	w := g.ways[key]
	switch {
	case w == nil:
		if g.maxNodes > 0 && len(g.ways) >= g.maxNodes {
			g.dropOldestWayLocked()
		}
		w = &way{from: from, to: to, first: at}
		g.ways[key] = w
	case at.Before(w.last):
		if at.Before(w.first) {
			w.first = at
		}
		return
	}
	w.last = at
	if len(w.rounds) > 0 && slices.Equal(w.rounds[0], steps) {
		steps = w.rounds[0] // the usual case: the same way as before
	}
	w.rounds = append([][]step{steps}, w.rounds[:min(len(w.rounds), recentRounds-1)]...)
}

func (g *Graph) dropOldestWayLocked() {
	var oldest *way
	for _, w := range g.ways {
		if oldest == nil || w.last.Before(oldest.last) {
			oldest = w
		}
	}
	if oldest != nil {
		delete(g.ways, step{oldest.from, oldest.to})
	}
}

// waysLocked returns the ways that match, in order. Only the live ones carry their steps: what an agent's
// traces said in the past is in the graph's edges, which know when they were seen.
func (g *Graph) waysLocked(live bool, match func(*way) bool) []way {
	var out []way
	for _, w := range g.ways {
		if !match(w) {
			continue
		}
		seen := *w
		if !live {
			seen.rounds = nil
		}
		out = append(out, seen)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := strings.Compare(out[i].from, out[j].from); c != 0 {
			return c < 0
		}
		return out[i].to < out[j].to
	})
	return out
}

// adjacency is what the newest traces walked, without what failed.
func (w way) adjacency(failed map[string]bool) map[string]map[string]bool {
	adj := map[string]map[string]bool{}
	for _, round := range w.rounds {
		for _, s := range round {
			if s.failsWith(failed) || adj[s.from][s.to] {
				continue
			}
			if adj[s.from] == nil {
				adj[s.from] = map[string]bool{}
			}
			adj[s.from][s.to] = true
		}
	}
	return adj
}

func (s step) failsWith(failed map[string]bool) bool {
	return len(failed) > 0 && (failed[s.from] || failed[s.to] || failed[EdgeID(s.from, EdgePath, s.to)])
}

// past returns the way's route through the first step that fails, or nil when none does. A hop that did not
// answer leaves a gap in a trace, and then the route names the ends of the gap and invents nothing between them.
func (w way) past(failed map[string]bool) []string {
	for _, round := range w.rounds {
		for _, s := range round {
			if !s.failsWith(failed) {
				continue
			}
			adj := w.adjacency(nil)
			route := bfsRoute(adj, w.from, s.from)
			if route == nil {
				route = []string{w.from, s.from}
			}
			route = append(route, s.to)
			if rest := bfsRoute(adj, s.to, w.to); rest != nil {
				return append(route, rest[1:]...)
			}
			return append(route, w.to)
		}
	}
	return nil
}

// fallsWith returns the failed element and what fails with it: a router takes the addresses that it carries.
func (g *simGraph) fallsWith(target string) map[string]bool {
	failed := map[string]bool{target: true}
	if g.nodes[target].Kind == NodeDevice {
		for _, e := range g.edges {
			if e.Kind == EdgeDevice && e.From == target {
				failed[e.To] = true
			}
		}
	}
	return failed
}

// hitWays returns the ways that pass the failed element: those that nothing the map knows could replace, and
// those that go on another way. The ways come in the agents' order, so what one agent can still reach is
// worked out once.
func (g *simGraph) hitWays(ways []way, agents []Node, failed map[string]bool, meter *simMeter) (broken, rerouted []PathImpact) {
	before, after := g.adjacency(EdgePath, false, nil), g.adjacency(EdgePath, false, failed)
	counted := make(map[string]bool, len(agents))
	for _, agent := range agents {
		counted[agent.ID] = true
	}
	var had, left map[string]string // what the agent reached, and what it still would
	for i, w := range ways {
		if !counted[w.from] {
			continue
		}
		if !meter.spend(1) {
			break
		}
		if i == 0 || ways[i-1].from != w.from {
			had, left = nil, nil
		}
		route := w.past(failed)
		if w.rounds == nil { // the past: the edges of that time say which way there was
			had = parentsOnce(had, before, w.from)
			if route = routeTo(had, w); !routeUses(route, failed) {
				route = nil
			}
		}
		if route == nil {
			continue
		}
		hit := PathImpact{From: w.from, To: w.to, Status: PathBroken, Route: route}
		if !failed[w.from] { // another flow of the same traces first, then any way on the map
			if hit.AltRoute = bfsRoute(w.adjacency(failed), w.from, w.to); hit.AltRoute == nil {
				left = parentsOnce(left, after, w.from)
				hit.AltRoute = routeTo(left, w)
			}
		}
		if hit.AltRoute == nil {
			broken = append(broken, hit)
			continue
		}
		hit.Status = PathRerouted
		rerouted = append(rerouted, hit)
	}
	return broken, rerouted
}

func parentsOnce(parents map[string]string, adj map[string]map[string]bool, start string) map[string]string {
	if parents == nil {
		return bfsParents(adj, start)
	}
	return parents
}

func routeTo(parents map[string]string, w way) []string {
	if _, reached := parents[w.to]; !reached {
		return nil
	}
	return rebuild(parents, w.from, w.to)
}
