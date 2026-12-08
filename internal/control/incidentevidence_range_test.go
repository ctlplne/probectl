// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/topology"
)

func TestIncidentEvidenceRCAUsesHistoricalTenantTopology(t *testing.T) {
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	graph := topology.NewMemoryStore()
	graph.ObserveServiceEdge("tenant-a", topology.ServiceEdgeInput{Source: "historical", Destination: "owned", DestPort: 443, Transport: "tcp"}, at)
	graph.ObserveServiceEdge("tenant-a", topology.ServiceEdgeInput{Source: "future", Destination: "owned", DestPort: 443, Transport: "tcp"}, at.Add(time.Hour))
	graph.ObserveServiceEdge("tenant-b", topology.ServiceEdgeInput{Source: "private", Destination: "owned", DestPort: 443, Transport: "tcp"}, at)

	question := incidentEvidenceQuestion(&incident.Incident{
		ID: "incident-a", Target: "owned", StartedAt: at.Add(-time.Minute), LastSeenAt: at,
	}, 24*time.Hour)
	if !question.Range.At.Equal(at) || !question.Range.Start.Equal(at.Add(-time.Minute)) || !question.Range.End.Equal(at) {
		t.Fatalf("incident RCA used a live or unrelated topology instant: %+v", question.Range)
	}
	if !question.Range.ChangeStart().Equal(at.Add(-time.Minute - 24*time.Hour)) {
		t.Fatalf("incident RCA omitted the change-only lookback: %+v", question.Range)
	}
	var eventPlan, otherPlan bool
	for _, query := range (ai.HeuristicPlanner{}).Plan(question) {
		if !query.Range.Start.Equal(at.Add(-time.Minute)) {
			t.Fatalf("incident RCA widened a non-change plane: %+v", query.Range)
		}
		if query.Domain == ai.DomainEvents {
			eventPlan = query.Range.ChangeStart().Equal(at.Add(-time.Minute - 24*time.Hour))
		} else {
			otherPlan = true
		}
	}
	if !eventPlan || !otherPlan {
		t.Fatalf("incident RCA planner lost change-only lookback or other planes: %+v", question)
	}
	engine := ai.NewEngine(ai.WithTopology(ai.NewTopologySource(graph)))
	for _, tc := range []struct {
		tenant string
		want   string
		deny   []string
	}{
		{"tenant-a", "service:historical", []string{"service:future", "service:private"}},
		{"tenant-b", "service:private", []string{"service:historical", "service:future"}},
	} {
		got, err := engine.Query(t.Context(), &auth.Principal{TenantID: tc.tenant, Permissions: map[string]bool{ai.PermTopologyRead: true}},
			ai.Query{Domain: ai.DomainTopology, Range: question.Range})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range got.Rows {
			node, _ := row["node"].(string)
			if node == tc.want {
				found = true
			}
			for _, forbidden := range tc.deny {
				if strings.Contains(node, forbidden) {
					t.Fatalf("%s RCA read future or foreign topology node %q", tc.tenant, node)
				}
			}
		}
		if !found || got.Tenant != tc.tenant {
			t.Fatalf("%s historical topology missing: %+v", tc.tenant, got)
		}
	}
}
