// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestAnAnswerAboutAnIncidentStartsWithTheIncident: a busy target has more measurements than an
// answer has room for. They used to take all of it, so the incident was never read and the first
// metric was named as its cause.
func TestAnAnswerAboutAnIncidentStartsWithTheIncident(t *testing.T) {
	const id = "0d000000-0000-4000-8000-000000000001"
	began := time.Date(2026, 12, 23, 11, 20, 0, 0, time.UTC)
	fs := fixtureSource{entities: []Row{
		{"id": id, "kind": "incident", "plane": "incident", "severity": "warning", "title": "Checkout: Shop is slow", "occurred_at": began.Add(time.Minute)},
		{"id": id + ":s1", "incident_id": id, "kind": "alert.firing", "plane": "network", "severity": "warning",
			"title": "Checkout: Shop is slow", "summary": "Checkout took 3.01 s, more than 2 s", "occurred_at": began},
		{"id": id + ":s2", "incident_id": id, "kind": "alert.resolved", "plane": "network", "severity": "warning",
			"title": "Checkout recovered (Shop is slow)", "summary": "Checkout took 210 ms, back to normal", "occurred_at": began.Add(time.Minute)},
	}}
	for i := range 80 {
		fs.metrics = append(fs.metrics, Row{"metric": fmt.Sprintf("probectl_probe_http_step_%d_ms", i), "value": float64(i), "plane": "metrics",
			"title": fmt.Sprintf("Checkout step %d took %d ms", i, i), "timestamp": began.Add(time.Hour)})
	}
	for i := range 5 {
		fs.events = append(fs.events, Row{"id": fmt.Sprintf("flow:src:%d", i), "kind": "flow.top_talker", "plane": "flow",
			"title": fmt.Sprintf("10.0.0.%d sent the most", i), "summary": "17.6 GB in 5394 flows"})
	}
	ask := func(events ...Row) Answer {
		t.Helper()
		with := fs
		with.events = append(slices.Clone(events), fs.events...)
		ans, err := NewAnalyzer(engineWith(with)).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{
			Text: "What is behind this incident?", Subject: map[string]string{"incident_id": id, "target": "shop.example"}})
		if err != nil {
			t.Fatal(err)
		}
		if !ans.RootCauseGrounded || ans.InsufficientEvidence || !citationsResolve(ans) || len(ans.Evidence) != 50 {
			t.Fatalf("grounded %t, insufficient %t, %d items: %s", ans.RootCauseGrounded, ans.InsufficientEvidence, len(ans.Evidence), ans.RootCause)
		}
		for _, step := range ans.InvestigationPlan {
			if step.Status != InvestigationQueried || step.Truncated != (step.Domain == DomainMetrics) {
				t.Errorf("the read of %s: %+v", step.Domain, step)
			}
		}
		return ans
	}

	// The values are from an hour after the incident, and the traffic is that of its own window.
	said := map[string]int{}
	for _, finding := range ask().Findings {
		if when, _, ok := strings.Cut(finding.Statement, ": "); ok && strings.HasPrefix(when, "Measured") {
			said[when]++
		}
	}
	if said["Measured after it"] == 0 || said["Measured before it"] != 0 || said["Measured at that time"] != 0 {
		t.Errorf("when the values were measured: %v", said)
	}

	const happened = `What happened: "Checkout: Shop is slow" — Checkout took 3.01 s, more than 2 s.`
	deploy := func(at time.Time) Row {
		return Row{"id": "ev1", "kind": "change", "plane": "change", "title": "Deploy checkout v2.31", "summary": "rollout to production",
			"target": "shop.example", "occurred_at": at}
	}
	if ans := ask(); !strings.HasPrefix(ans.RootCause, happened+" Nothing that was recorded before it explains it. Nothing was recorded about changes, routing, threats or other events in this window") ||
		ans.Confidence != ConfidenceLow {
		t.Errorf("an incident alone: %q (%s)", ans.RootCause, ans.Confidence)
	}
	if ans := ask(deploy(began.Add(-5 * time.Minute))); !strings.HasPrefix(ans.RootCause, `Most likely root cause: "Deploy checkout v2.31" — rollout to production, recorded for shop.example 5 minutes before. `+happened) ||
		!strings.HasPrefix(ans.Findings[0].Statement, "The likeliest cause: ") || len(ans.RootCauseCitations) != 2 {
		t.Errorf("a change before it: %q, %+v", ans.RootCause, ans.Findings)
	}
	if ans := ask(deploy(began.Add(5 * time.Minute))); !strings.HasPrefix(ans.RootCause, happened+" Nothing that was recorded before it explains it.") {
		t.Errorf("a change after it caused nothing: %q", ans.RootCause)
	}

	// A signal of the incident itself that lies deeper is its cause, however late it was reported.
	fs.entities = append(fs.entities, Row{"id": id + ":s3", "incident_id": id, "kind": "bgp.possible_hijack", "plane": "bgp", "severity": "critical",
		"title": "AS64666 announces 203.0.113.0/24", "summary": "its owner is AS64500", "occurred_at": began.Add(2 * time.Minute)})
	if ans := ask(); !strings.HasPrefix(ans.RootCause, `Most likely root cause: "AS64666 announces 203.0.113.0/24" — its owner is AS64500. `+happened) || ans.Confidence != ConfidenceHigh {
		t.Errorf("a hijack in the same incident: %q (%s)", ans.RootCause, ans.Confidence)
	}
}

// TestTheTimeOfAnErrorIsNotSaid: "looked up its name in 40 ms" reads as if the name were found, in
// an answer about a site whose name does not exist. An agent for which the test works still tells.
func TestTheTimeOfAnErrorIsNotSaid(t *testing.T) {
	const id = "0d000000-0000-4000-8000-000000000002"
	at := time.Date(2026, 12, 23, 15, 58, 0, 0, time.UTC)
	row := func(metric, agent string, value float64, title string) Row {
		return Row{"metric": metric, "agent_id": agent, "test_id": "shop", "target": "shop.example", "value": value, "plane": "metrics", "title": title, "timestamp": at}
	}
	fs := fixtureSource{
		entities: []Row{{"id": id + ":s1", "incident_id": id, "kind": "alert.firing", "plane": "network", "severity": "critical",
			"title": "Shop fails: the name shop.example does not exist", "occurred_at": at}},
		metrics: []Row{
			row("probectl_probe_success", "branch", 0, "Shop fails"),
			row("probectl_probe_http_dns_ms", "branch", 40.3, "Shop looked up its name in 40.3 ms"),
			row("probectl_probe_duration_seconds", "hq", 0.021, "Shop took 21 ms"),
			row("probectl_probe_loss_ratio", "branch", 1, "Shop lost all"),
			row("probectl_probe_success", "home", 1, "Shop works"),
			row("probectl_probe_duration_seconds", "home", 0.2, "Shop took 200 ms"),
		}}
	ans, err := NewAnalyzer(engineWith(fs)).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{
		Text: "What is behind this incident?", Subject: map[string]string{"incident_id": id, "target": "shop.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ans.RootCause, " What to check first: how the name is spelled, ") {
		t.Errorf("a known failure without what to look at: %q", ans.RootCause)
	}
	var said []string
	for _, finding := range ans.Findings {
		said = append(said, finding.Statement)
	}
	all := strings.Join(said, "\n")
	for _, want := range []string{"Shop fails", "Shop lost all", "Shop took 200 ms"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	for _, not := range []string{"looked up its name", "took 21 ms"} {
		if strings.Contains(all, not) {
			t.Errorf("%q is the time of an error, in\n%s", not, all)
		}
	}
	if len(ans.Evidence) != 7 {
		t.Errorf("%d items of evidence, and all 7 were read", len(ans.Evidence))
	}
}

// TestAMeasurementIsNoCause: a number that nobody judged is never named as what is wrong, and one
// that says by itself that something fails still is.
func TestAMeasurementIsNoCause(t *testing.T) {
	ask := func(row Row) Answer {
		t.Helper()
		ans, err := NewAnalyzer(engineWith(fixtureSource{metrics: []Row{row}})).Analyze(context.Background(), principal("tenant-a", allReadPerms()...),
			Question{Text: "Why is it slow?", Subject: map[string]string{"target": "shop.example"}})
		if err != nil {
			t.Fatal(err)
		}
		return ans
	}
	for _, metric := range []string{"probectl_probe_http_connect_ms", "probectl_probe_loss_ratio", "probectl_device_if_errors_increase", "my_own_gauge"} {
		ans := ask(Row{"metric": metric, "value": 0.0, "plane": "metrics", "title": "Checkout connected in 0 ms"})
		if !ans.InsufficientEvidence || !strings.HasPrefix(ans.RootCause, "Insufficient evidence: only measurements were found") ||
			len(ans.Findings) != 1 || !strings.HasPrefix(ans.Findings[0].Statement, "Measured: ") {
			t.Errorf("%s: %q, %+v", metric, ans.RootCause, ans.Findings)
		}
	}
	for metric, value := range map[string]float64{"probectl_probe_success": 0, "probectl_agent_up": 0, "probectl_probe_loss_ratio": 0.4} {
		if ans := ask(Row{"metric": metric, "value": value, "plane": "metrics", "title": "Checkout fails"}); ans.InsufficientEvidence || !strings.Contains(ans.RootCause, "Checkout fails") {
			t.Errorf("%s at %g: %q", metric, value, ans.RootCause)
		}
	}
}

// TestEverySourceGetsItsShare: what one source leaves, the others get, and no more than the room.
func TestEverySourceGetsItsShare(t *testing.T) {
	for _, tc := range []struct {
		have []int
		room int
		want []int
	}{
		{[]int{80, 5, 3, 0}, 50, []int{42, 5, 3, 0}},
		{[]int{80, 80, 80, 80}, 50, []int{13, 13, 12, 12}},
		{[]int{2, 1}, 50, []int{2, 1}},
		{[]int{4, 4}, 0, []int{0, 0}},
		{nil, 50, []int{}},
	} {
		reads := make([]Result, len(tc.have))
		for i, n := range tc.have {
			reads[i].Rows = make([]Row, n)
		}
		if got := evidenceShares(reads, tc.room); !slices.Equal(got, tc.want) {
			t.Errorf("%v in %d: %v, want %v", tc.have, tc.room, got, tc.want)
		}
	}
}

// TestANewRouteIsToldOnce: each test that takes the new route reports it with times of its own, and the change
// log has it once more. An answer said the same three times, and had no room for the slow page.
func TestANewRouteIsToldOnce(t *testing.T) {
	const id = "0d000000-0000-4000-8000-000000000003"
	at := time.Date(2026, 12, 25, 3, 46, 40, 0, time.UTC)
	const moved = "The route to shop.example changed"
	row := func(name string, after time.Duration, more Row) Row {
		r := Row{"id": name, "plane": "path", "kind": "path.change", "severity": "warning", "title": moved, "target": "shop.example",
			"summary": fmt.Sprintf("There and back takes %d.2 ms now.", 43+len(name)), "occurred_at": at.Add(after)}
		for k, v := range more {
			r[k] = v
		}
		return r
	}
	inside := Row{"incident_id": id, "plane": "network"}
	fs := fixtureSource{
		entities: []Row{row(id+":s1", 0, inside), row(id+":s02", time.Minute, inside),
			row(id+":s003", 2*time.Minute, Row{"incident_id": id, "plane": "network", "kind": "alert.firing", "severity": "critical", "title": "Shop checkout is slow", "summary": "100 ms, more than 75 ms"})},
		events: []Row{row("c1", 0, nil), row("c02", time.Minute, nil),
			row("policy", -12*time.Second, Row{"plane": "change", "kind": "change", "title": "edge: send the shop's traffic through provider B", "summary": "for the maintenance"})},
	}
	ans, err := NewAnalyzer(engineWith(fs)).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{
		Text: "What is behind this incident?", Subject: map[string]string{"incident_id": id, "target": "shop.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans.RootCause, `Most likely root cause: "edge: send the shop's traffic through provider B" — for the maintenance, recorded for shop.example 2 minutes before. What happened: "Shop checkout is slow"`) {
		t.Errorf("the cause: %q", ans.RootCause)
	}
	var said []string
	for _, f := range ans.Findings {
		said = append(said, f.Statement)
	}
	all := strings.Join(said, "\n")
	if strings.Count(all, moved) != 1 || !strings.Contains(all, "Shop checkout is slow") {
		t.Errorf("the findings:\n%s", all)
	}
}

// A shop was slow for half a minute, nine minutes after one release. Another release came three minutes later, and 77
// seconds after that its checkout answered with errors. The answer blamed the first one (DPR-1405).
func TestTheReleaseBeforeTheFailureIsSuspected(t *testing.T) {
	const id = "0d000000-0000-4000-8000-000000000003"
	at := func(minute, second int) time.Time { return time.Date(2026, 12, 26, 10, minute, second, 0, time.UTC) }
	signal := func(n int, kind, severity, title string, when time.Time) Row {
		return Row{"id": fmt.Sprintf("%s:s%d", id, n), "incident_id": id, "kind": kind, "plane": "network", "severity": severity, "title": title, "occurred_at": when}
	}
	release := func(n int, title string, when time.Time) Row {
		return Row{"id": fmt.Sprintf("ev%d", n), "kind": "change", "plane": "change", "title": title, "target": "shop.example", "occurred_at": when}
	}
	ans, err := NewAnalyzer(engineWith(fixtureSource{
		entities: []Row{
			{"id": id, "kind": "incident", "plane": "incident", "severity": "critical", "title": "Shop checkout failing: it answered with status 500", "occurred_at": at(14, 26)},
			signal(1, "alert.firing", "warning", "Shop checkout: Slower than usual", at(9, 26)),
			signal(2, "alert.resolved", "warning", "Shop checkout recovered (Slower than usual)", at(9, 57)),
			signal(3, "alert.firing", "critical", "Shop checkout failing: it answered with status 500", at(14, 26)),
		},
		events: []Row{release(1, "Shop 4.11: small fixes", at(0, 34)), release(2, "Shop 4.12: new checkout", at(12, 36)), release(3, "Shop 4.11 again", at(27, 53))},
	})).Analyze(context.Background(), principal("tenant-a", allReadPerms()...), Question{
		Text: "What is behind this incident?", Subject: map[string]string{"incident_id": id, "target": "shop.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `Most likely root cause: "Shop 4.12: new checkout", recorded for shop.example 1 minute before. ` +
		`What happened: "Shop checkout failing: it answered with status 500".`; !strings.HasPrefix(ans.RootCause, want) {
		t.Errorf("the answer is %q, want it to begin with %q", ans.RootCause, want)
	}
}
