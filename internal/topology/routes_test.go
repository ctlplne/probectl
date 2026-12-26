// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package topology

import (
	"slices"
	"testing"
	"time"
)

// A route that the own routers do not have any more leaves the map at once, with the networks that nobody else reaches.
// It stays where somebody asks how things were.
func TestReplaceRoutes(t *testing.T) {
	names := func(s Snapshot) (out []string) {
		label := map[string]string{}
		for _, n := range s.Nodes {
			label[n.ID] = n.Label
		}
		for _, e := range s.Edges {
			out = append(out, label[e.From]+" "+label[e.To])
			delete(label, e.From)
			delete(label, e.To)
		}
		for _, alone := range label {
			out = append(out, alone)
		}
		slices.Sort(out)
		return out
	}
	for name, store := range map[string]Store{"memory": NewMemoryStore(), "indexed": NewIndexedStore()} {
		t.Run(name, func(t *testing.T) {
			graph, err := store.ForTenant("a")
			if err != nil {
				t.Fatal(err)
			}
			at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
			expect := func(when string, snapshot Snapshot, want ...string) {
				t.Helper()
				if got := names(snapshot); !slices.Equal(got, want) {
					t.Errorf("%s the map shows %q, want %q", when, got, want)
				}
			}
			ours, stranger := RoutingInput{Prefix: "198.51.100.0/24", OriginASN: 64510}, RoutingInput{Prefix: "198.51.100.0/25", OriginASN: 64666}
			graph.ObserveRouting(RoutingInput{Prefix: "203.0.113.0/24", OriginASN: 64700}, at)
			graph.ReplaceRoutes([]RoutingInput{ours, {Prefix: "0.0.0.0/0"}}, at)
			expect("before", graph.Latest(), "AS64510 198.51.100.0/24", "AS64700 203.0.113.0/24")
			graph.ReplaceRoutes([]RoutingInput{ours, stranger}, at.Add(time.Minute))
			expect("while a stranger is there", graph.Latest(), "AS64510 198.51.100.0/24", "AS64666 198.51.100.0/25", "AS64700 203.0.113.0/24")
			graph.ReplaceRoutes([]RoutingInput{ours}, at.Add(2*time.Minute))
			expect("after that", graph.Latest(), "AS64510 198.51.100.0/24", "AS64700 203.0.113.0/24")
			expect("for that minute", graph.SnapshotAt(at.Add(time.Minute)), "AS64510 198.51.100.0/24", "AS64666 198.51.100.0/25")
			graph.ReplaceRoutes([]RoutingInput{stranger}, at.Add(3*time.Minute))
			expect("when the stranger is back alone", graph.Latest(), "AS64666 198.51.100.0/25", "AS64700 203.0.113.0/24")
			graph.ReplaceRoutes(nil, at.Add(4*time.Minute))
			expect("without routers", graph.Latest(), "AS64700 203.0.113.0/24")

			other, err := store.ForTenant("b")
			if err != nil {
				t.Fatal(err)
			}
			expect("of another tenant", other.Latest())
		})
	}
}
