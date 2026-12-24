// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"strings"
	"testing"
	"time"
)

// incidentStore reads incidents as the real store does: one by its ID, the latest, or all.
type incidentStore struct{ fixtureSource }

func (s incidentStore) QueryEntities(_ context.Context, _ string, sel map[string]string, _ int) ([]Row, error) {
	wanted := sel["incident_id"]
	if wanted == "" && sel["latest_incident"] == "true" {
		wanted = "i2"
	}
	var out []Row
	for _, row := range s.entities {
		about, _ := row["target"].(string)
		if wanted == "" && (sel["target"] == "" || strings.HasPrefix(about, sel["target"])) || row["id"] == wanted || row["incident_id"] == wanted {
			out = append(out, row)
		}
	}
	return out, nil
}

// shopIncidents are two incidents of one tenant, the newest first: traffic over the limit of a
// rule, which the incident keeps under a key of the rule, and a page that fails after a release.
func shopIncidents(began time.Time) *Engine {
	fs := fixtureSource{
		entities: []Row{
			{"id": "i2", "kind": "incident", "plane": "incident", "severity": "warning", "title": "branch router over 500 Kbps",
				"target": "query:58c6:e78c", "started_at": began.Add(time.Hour), "occurred_at": began.Add(time.Hour)},
			{"id": "i2:s1", "incident_id": "i2", "kind": "alert.firing", "plane": "flow", "severity": "warning",
				"title": "branch router over 500 Kbps", "occurred_at": began.Add(time.Hour)},
			{"id": "i1", "kind": "incident", "plane": "incident", "severity": "critical", "title": "Shop checkout failing: it answered with status 404",
				"target": "shop.example:443", "started_at": began, "occurred_at": began.Add(time.Minute)},
			{"id": "i1:s1", "incident_id": "i1", "kind": "alert.firing", "plane": "network", "severity": "critical",
				"title": "Shop checkout failing: it answered with status 404", "occurred_at": began},
		},
		events: []Row{
			{"id": "after", "kind": "change", "plane": "change", "title": "shop release 43", "occurred_at": began.Add(2 * time.Hour)},
			{"id": "before", "kind": "change", "plane": "change", "title": "shop release 42", "occurred_at": began.Add(-time.Minute)},
		},
	}
	return NewEngine(WithMetrics(fs), WithEvents(fs), WithEntities(incidentStore{fs}), WithTopology(fs))
}

// A question that names an incident in any way gets the answer that its page gives: the change
// before it is the suspect, and a later one is not.
func TestAQuestionAboutAnIncidentIsAnsweredFromTheIncident(t *testing.T) {
	began := time.Date(2026, 12, 24, 1, 12, 46, 0, time.UTC)
	ask := func(q Question) Answer {
		t.Helper()
		ans, err := NewAnalyzer(shopIncidents(began)).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), q)
		if err != nil {
			t.Fatal(err)
		}
		return ans
	}
	for name, q := range map[string]Question{
		"by its title": {Text: "Why is the shop checkout failing?"},
		// The console resolves the name of a test to its host before it asks.
		"by its title and its host": {Text: "Why is the shop checkout failing?", Subject: map[string]string{"target": "shop.example"}},
		"by its ID":                 {Text: "What is behind this?", Subject: map[string]string{"incident_id": "i1"}},
	} {
		ans := ask(q)
		if !strings.HasPrefix(ans.RootCause, `Most likely root cause: "shop release 42", recorded 1 minute before. What happened: "Shop checkout failing`) {
			t.Errorf("%s: %q", name, ans.RootCause)
		}
		for _, step := range ans.InvestigationPlan {
			if step.Selector["incident_id"] != "i1" || step.Selector["target"] != "shop.example" || !step.WindowStart.Equal(began) || !step.WindowEnd.Equal(began.Add(time.Minute)) {
				t.Errorf("%s: the read of %s looks elsewhere: %+v", name, step.Domain, step)
			}
		}
	}

	// The latest one names no address: its answer claims nothing about records that nobody read.
	latest := ask(Question{Text: "What caused the latest incident?"})
	if latest.RootCause != `What happened: "branch router over 500 Kbps".`+incidentAlone || len(latest.InvestigationPlan) != 1 || latest.Confidence != ConfidenceLow {
		t.Errorf("the latest incident: %q, %+v", latest.RootCause, latest.InvestigationPlan)
	}

	// Words that any incident could have choose none, and neither does an incident about another address.
	for _, text := range []string{"Why is it failing?", "What is slow?", "Why is api.example failing?", "Is the shop checkout of api.example failing?"} {
		if plan := ask(Question{Text: text}).InvestigationPlan; plan[0].Selector["incident_id"] != "" {
			t.Errorf("%q was taken for a question about an incident: %+v", text, plan[0])
		}
	}
}

// Without the right to read incidents, the question stays as it was asked.
func TestAQuestionAboutAnIncidentNeedsTheRightToReadIt(t *testing.T) {
	began := time.Date(2026, 12, 24, 1, 12, 46, 0, time.UTC)
	ans, err := NewAnalyzer(shopIncidents(began)).Analyze(context.Background(),
		principal("tenant-a", PermEventsRead, PermMetricsRead), Question{Text: "Why is the shop checkout failing?"})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range ans.InvestigationPlan {
		if step.Selector["incident_id"] != "" || step.Selector["target"] != "" {
			t.Errorf("the title of an incident reached someone who may not read it: %+v", step)
		}
	}
}

func TestSharedWords(t *testing.T) {
	for _, tc := range []struct {
		question, title string
		want            int
	}{
		{"Why is Shop checkout failing?", "Shop checkout failing: it answered with status 404", 3},
		{"what happened to sample-router-branch", "sample-router-branch over 500 Kbps", 3},
		{"Why is checkout slow?", "checkout failing: nothing listens there", 1},
		{"Why is it failing?", "is it failing", 0},
		{"", "Shop checkout failing", 0},
	} {
		if got := sharedWords(tc.question, tc.title); got != tc.want {
			t.Errorf("%q and %q share %d words, want %d", tc.question, tc.title, got, tc.want)
		}
	}
}
