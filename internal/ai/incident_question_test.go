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
		{"Why is Shop checkout failing?", "Shop checkout failing: it answered with status 404", 2},
		{"what happened to sample-router-branch", "sample-router-branch over 500 Kbps", 3},
		{"Why is checkout slow?", "checkout failing: nothing listens there", 1},
		{"Why is it failing?", "is it failing", 0},
		{"", "Shop checkout failing", 0},
		// "to" before a name says nothing, and a common word inside a run keeps it together.
		{"What happened to probe-b?", "Call from probe-a to probe-b failing", 2},
		{"What happened to probe-b?", "Connection trouble at probe-b", 2},
		{"Why did the call from probe-a to probe-b fail?", "Call from probe-a to probe-b failing", 7},
	} {
		if got := sharedWords(tc.question, tc.title); got != tc.want {
			t.Errorf("%q and %q share %d words, want %d", tc.question, tc.title, got, tc.want)
		}
	}
}

// officeIncidents are what the evaluation of v0.7.12 had when it asked what happened to office B: a blip of
// an hour ago, seen when a test was new, and the line that loses packets now.
func officeIncidents(now time.Time) *Engine {
	bad := now.Add(-22 * time.Minute)
	fs := fixtureSource{entities: []Row{
		{"id": "line", "kind": "incident", "plane": "incident", "severity": "critical", "status": "open", "title": "Connection trouble at probe-b", CommonCauseField: true,
			"summary": "All 6 tests from or to probe-b are in trouble. On average 11% of the packets are lost. Look at the line, the router and the provider of probe-b first.",
			"target":  "shop.example:80", "started_at": bad, "occurred_at": now},
		{"id": "line:s2", "incident_id": "line", "kind": "alert.firing", "plane": "network", "severity": "warning", "title": "Call from probe-a to probe-b: Poor calls", "occurred_at": bad.Add(3 * time.Minute)},
		{"id": "line:s1", "incident_id": "line", "kind": "alert.firing", "plane": "network", "severity": "critical", "title": "shop.example failing: no answer in time", "occurred_at": bad},
		{"id": "blip", "kind": "incident", "plane": "incident", "severity": "critical", "status": "resolved", "title": "Call from probe-a to probe-b failing: the agent at 10.22.0.10:5004 did not answer the call",
			"target": "10.22.0.10:5004", "started_at": now.Add(-time.Hour), "occurred_at": now.Add(-59 * time.Minute)},
		{"id": "blip:s1", "incident_id": "blip", "kind": "alert.firing", "plane": "network", "severity": "critical",
			"title": "Call from probe-a to probe-b failing: the agent at 10.22.0.10:5004 did not answer the call", "occurred_at": now.Add(-time.Hour)},
	}}
	return NewEngine(WithMetrics(fs), WithEvents(fs), WithEntities(incidentStore{fs}), WithTopology(fs))
}

// Asked "What happened to office B?", it used to tell of the blip and to advise a look at a firewall (DPR-1328).
func TestTheOpenIncidentOfAPlaceAnswersForIt(t *testing.T) {
	now := time.Date(2026, 12, 25, 15, 0, 17, 0, time.UTC)
	ask := func(text string) Answer {
		t.Helper()
		ans, err := NewAnalyzer(officeIncidents(now)).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{Text: text})
		if err != nil {
			t.Fatal(err)
		}
		return ans
	}
	ans := ask("What happened to office B (probe-b) and when did it begin?")
	want := "Connection trouble at probe-b. It began on 25 December at 14:38:17 UTC and is not over. All 6 tests from or to probe-b are in trouble. " +
		"On average 11% of the packets are lost. Look at the line, the router and the provider of probe-b first."
	if !strings.HasPrefix(ans.RootCause, want) || !ans.RootCauseGrounded || ans.InsufficientEvidence {
		t.Errorf("it says\n%s\nwant\n%s\n%+v", ans.RootCause, want, ans)
	}
	if len(ans.Findings) != 3 || !strings.HasPrefix(ans.Findings[1].Statement, `At 14:38:17 UTC: "shop.example failing`) || !strings.HasPrefix(ans.Findings[2].Statement, "At 14:41:17 UTC") {
		t.Errorf("the signs are not in the order in which they came: %+v", ans.Findings)
	}
	// Repaired, it stays open for a while, and the answer says that it is over.
	repaired := officeIncidents(now)
	repairedAt := now.Add(-4 * time.Minute)
	for _, row := range repaired.entities.(incidentStore).entities {
		if row["id"] == "line" {
			row["recovered_at"] = repairedAt
		}
	}
	after, err := NewAnalyzer(repaired).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{Text: "What happened to office B (probe-b) and when did it begin?"})
	if err != nil || !strings.HasPrefix(after.RootCause, "Connection trouble at probe-b. It began on 25 December at 14:38:17 UTC, and everything in it is well again since 14:56:17 UTC. ") {
		t.Errorf("after the repair: %s %v", after.RootCause, err)
	}
	// Who asks about the call gets the call.
	if ans := ask("Why did the call from probe-a to probe-b fail?"); !strings.Contains(ans.RootCause, "did not answer the call") {
		t.Errorf("asked about the call: %s", ans.RootCause)
	}
}
