// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import (
	"strings"
	"testing"
	"time"
)

func TestAQuestionAboutTheStateOfThingsIsNotAQuestionAboutACause(t *testing.T) {
	everything := StateQuestion{Tests: true, Agents: true, Incidents: true, All: true}
	something := StateQuestion{Tests: true, Agents: true, Incidents: true}
	for question, want := range map[string]*StateQuestion{
		"Which of my tests is failing right now and why?": {Tests: true, All: true, Why: true},
		"Which tests fail?":                  {Tests: true, All: true},
		"Are all agents online?":             {Agents: true, All: true},
		"Are there any open incidents?":      {Incidents: true, All: true},
		"What is down right now?":            &everything,
		"What's wrong?":                      &everything,
		"Is everything ok?":                  &everything,
		"Are there any problems right now?":  &everything,
		"any issues?":                        &everything,
		"How is my network?":                 &everything,
		"What's going on?":                   &everything,
		"Give me an overview":                &everything,
		"Is there a hijack of 192.0.2.0/24?": nil,
		"Is anything broken?":                &everything,
		"Is the path between hq and branch healthy, and how fast?": &something,
		"How fast is example.com?":                                 &something,
		"what is the latency to 1.1.1.1?":                          &something,
		"Is Checkout up?":                                          &something,
		"Why is api.example.com slow?":                             nil,
		"What caused the latest incident?":                         nil,
		"What is the root cause of the outage?":                    nil,
		"What is wrong with Checkout?":                             nil,
		"Did a routing change affect 192.0.2.0/24?":                nil,
		"What changed today?":                                      nil,
		"Explain this incident: Checkout failing. What caused it, and what does the evidence show?": nil,
		"How do I add an agent?": nil,
		"":                       nil,

		"Which tests have a slow response?": {Tests: true, All: true, Speed: Slowest},
		"What is the slowest test?":         {Tests: true, All: true, Speed: Slowest},
		"Is anything slow right now?":       {Tests: true, All: true, Speed: Slowest},
		"How fast are my tests?":            {Tests: true, All: true, Speed: Slowest},
		"Which test is the fastest?":        {Tests: true, All: true, Speed: Fastest},
		"Why is the shop slow?":             nil,
	} {
		got, ok := AsksForState(question)
		if ok != (want != nil) || ok && got != *want {
			t.Errorf("%q: %+v %v, want %+v", question, got, ok, want)
		}
	}
}

func TestAQuestionThatNamesSomethingIsNotAboutEverything(t *testing.T) {
	for question, want := range map[string]bool{
		"Any issues with 192.0.2.0/24?": true, "Is anything wrong on core-sw-1?": true, "Any problems at shop.example?": true,
		"What is wrong right now?": false, "Which tests fail, and why?": false, "How is my network?": false,
	} {
		if got := NamesSomething(question); got != want {
			t.Errorf("%q names something: %v, want %v", question, got, want)
		}
	}
}

// "Is the gateway ping normal, how fast is it, and since when does it work?" got the newest value alone.
func TestATestThatWorksSaysSinceWhenAndWhatIsNormal(t *testing.T) {
	now := time.Date(2026, 12, 26, 14, 30, 0, 0, time.UTC)
	reading := func(ms float64, since time.Duration, seen bool) TestReading {
		return TestReading{Agent: "hq", Works: true, Millis: ms, At: now.Add(-11 * time.Second), Low: 0.1, High: 0.5, Since: now.Add(-since), SinceSeen: seen}
	}
	for want, results := range map[string][]TestReading{
		`"Gateway ping" works: 0.4 ms there and back, measured 11 seconds ago. It has worked without a break since 26 December at 13:30 UTC. That is normal: it mostly takes between 0.1 ms and 0.5 ms.`:                                          {reading(0.4, time.Hour, true)},
		`"Gateway ping" works: 40.0 ms there and back, measured 11 seconds ago. It has not failed since 26 December at 12:30 UTC, the earliest that this server remembers. That is slower than usual: it mostly takes between 0.1 ms and 0.5 ms.`: {reading(40, 2*time.Hour, false)},
		`"Gateway ping" works: 0.4 ms there and back, measured 11 seconds ago.`: {{Agent: "hq", Works: true, Millis: 0.4, At: now.Add(-11 * time.Second)}},
	} {
		got := StateAnswer("a1", "t", "Is the gateway ping normal?", State{Named: []string{"Gateway ping"}, Tests: []TestState{{ID: "t1", Name: "Gateway ping", Kind: "icmp", Results: results}}}, now)
		if got.RootCause != want {
			t.Errorf("got  %s\nwant %s", got.RootCause, want)
		}
	}
}

func TestTheAnswerSaysWhatFailsAndCitesIt(t *testing.T) {
	now := time.Date(2026, 12, 24, 11, 30, 0, 0, time.UTC)
	none, some := 0.0, 0.25
	fails := TestState{ID: "t1", Name: "Checkout page", Kind: "http", Problem: "it answered with status 404, expected was 200-399",
		Results: []TestReading{{Agent: "hq", At: now.Add(-30 * time.Second)}}}
	works := TestState{ID: "t2", Name: "Branch to HQ", Kind: "agent", Results: []TestReading{
		{Agent: "branch", Works: true, Millis: 0.52, Loss: &none, At: now.Add(-12 * time.Second)},
		{Agent: "hq", Works: true, Millis: 0.4, Loss: &none, At: now.Add(-20 * time.Second)},
	}}
	lossy := TestState{ID: "t3", Name: "Resolver", Kind: "icmp", Results: []TestReading{{Works: true, Millis: 120.4, Loss: &some, At: now}}}
	poor := TestState{ID: "t8", Name: "Call to the branch", Kind: "agent", Results: []TestReading{
		{Agent: "hq", Works: true, Millis: 119, Loss: &some, Poor: "calls sound poor, 2.9 of 5", At: now},
		{Agent: "lab", Works: true, Millis: 4, Loss: &none, At: now}}}
	silent := TestState{ID: "t4", Name: "New one"}
	late := TestState{ID: "t7", Name: "Far site", Last: now.Add(-3 * time.Hour)}
	refused := TestState{ID: "t5", Name: "Inside", Refused: "it asks an address inside your network, which it may not do yet"}
	off := TestState{ID: "t6", Name: "Old one", Off: true}
	online := AgentState{ID: "a1", Name: "hq", Online: true, LastSeen: now}
	gone := AgentState{ID: "a2", Name: "branch", LastSeen: now.Add(-7 * time.Minute)}
	waiting := AgentState{ID: "a3", Name: "new-site"}
	hijack := IncidentState{ID: "i1", Title: "Route hijack", Severity: "critical", Started: now.Add(-3 * time.Hour)}
	line := IncidentState{ID: "i2", Title: "Connection trouble at branch", Severity: "critical", Started: now.Add(-22 * time.Minute), Cause: "All 6 tests from or to branch are in trouble."}

	well := now.Add(-12 * time.Minute)
	over := line
	over.Recovered, over.Cause = &well, "All 6 tests from or to branch were in trouble."

	for name, c := range map[string]struct {
		state State
		want  string
		cites int
	}{
		"one that is over waits, and says so": {State{Tests: []TestState{works}, Incidents: []IncidentState{over}},
			`1 incident is open: "Connection trouble at branch" (well again since ` + well.UTC().Format("15:04:05 UTC") + `). All 6 tests from or to branch were in trouble. The only test passes.`, 2},
		"what still goes on comes before what is over": {State{Incidents: []IncidentState{over, hijack}},
			`2 incidents are open: "Route hijack" and "Connection trouble at branch" (well again since ` + well.UTC().Format("15:04:05 UTC") + `). About "Connection trouble at branch": All 6 tests from or to branch were in trouble.`, 2},
		"something fails": {State{Tests: []TestState{works, off, fails}},
			`1 of 2 tests fails: "Checkout page" (it answered with status 404, expected was 200-399). 1 passes.`, 3},
		"the only test fails": {State{Tests: []TestState{fails, off}}, `The only test fails: "Checkout page" (it answered with status 404, expected was 200-399).`, 2},
		"all is well": {State{Tests: []TestState{works, lossy}, Agents: []AgentState{online, waiting}, Incidents: []IncidentState{}},
			`Both tests pass. No incident is open. The only agent is online.`, 3},
		"not every test says something": {State{Tests: []TestState{works, silent, refused}},
			`1 does not run: "Inside" (it asks an address inside your network, which it may not do yet). 1 has no result yet: "New one". 1 passes.`, 3},
		"a result is too old":         {State{Tests: []TestState{works, late}}, `1 has no result now: "Far site" (the last one was 3 hours ago). 1 passes.`, 2},
		"one whose result is too old": {State{Named: []string{"Far site"}, Tests: []TestState{late}}, `"Far site" has had no result for 3 hours.`, 1},
		"nothing runs between two agents": {State{Named: []string{"hq", "branch"}, Agents: []AgentState{gone}},
			`The agent branch is offline. It was last heard from 7 minutes ago. No test runs between hq and branch.`, 1},
		"an agent is gone": {State{Agents: []AgentState{online, gone}}, `1 of 2 agents is offline: branch (last heard from 7 minutes ago).`, 2},
		"incidents":        {State{Incidents: []IncidentState{hijack}}, `1 incident is open: "Route hijack".`, 1},
		"something works badly": {State{Tests: []TestState{works, poor}, Incidents: []IncidentState{}},
			`1 of 2 tests answers, but badly: "Call to the branch" (calls sound poor, 2.9 of 5). 1 passes. No incident is open.`, 2},
		"what several troubles have in common comes first": {State{Tests: []TestState{poor, fails}, Incidents: []IncidentState{hijack, line}},
			`2 incidents are open: "Route hijack" and "Connection trouble at branch". About "Connection trouble at branch": All 6 tests from or to branch are in trouble. ` +
				`1 of 2 tests fails: "Checkout page" (it answered with status 404, expected was 200-399). 1 of 2 tests answers, but badly: "Call to the branch" (calls sound poor, 2.9 of 5).`, 4},
		"one that works badly": {State{Named: []string{"Call to the branch"}, Tests: []TestState{poor}},
			`"Call to the branch" answers, but badly on 1 of 2 agents: calls sound poor, 2.9 of 5. Newest result: 119 ms there and back from hq, 4.0 ms from lab, 25% lost, just now.`, 1},
		"one test": {State{Named: []string{"hq", "branch"}, Tests: []TestState{works}},
			`"Branch to HQ" works: 0.5 ms there and back from branch, 0.4 ms from hq, nothing lost, measured 12 seconds ago.`, 1},
		"one that loses packets": {State{Named: []string{"Resolver"}, Tests: []TestState{lossy}}, `"Resolver" works: 120 ms there and back, 25% lost, measured just now.`, 1},
		"one that fails": {State{Named: []string{"Checkout page"}, Tests: []TestState{fails}},
			`"Checkout page" fails: it answered with status 404, expected was 200-399.`, 1},
		"several of a kind": {State{Named: []string{"example.com"}, Tests: []TestState{lossy, fails}},
			`2 tests are about example.com. 1 of 2 tests fails: "Checkout page" (it answered with status 404, expected was 200-399). 1 passes. "Resolver" works: 120 ms there and back, 25% lost, measured just now.`, 2},
		"the slowest": {State{Speed: Slowest, Tests: []TestState{works, fails, lossy, silent}},
			`Of 2 tests, "Resolver" is the slowest: 120 ms there and back, 25% lost. Next: "Branch to HQ" (0.5 ms). "Checkout page" fails, so it has no time.`, 4},
		"the fastest":             {State{Speed: Fastest, Tests: []TestState{lossy, works}}, `Of 2 tests, "Branch to HQ" is the fastest: 0.5 ms there and back from branch, 0.4 ms from hq, nothing lost. Next: "Resolver" (120 ms).`, 2},
		"only one gives a time":   {State{Speed: Slowest, Tests: []TestState{works, off}}, `Only "Branch to HQ" gives a time now: 0.5 ms there and back from branch, 0.4 ms from hq, nothing lost.`, 2},
		"none of them has a time": {State{Speed: Slowest, Tests: []TestState{silent}}, `No test gives a time now.`, 1},
		"no test at all":          {State{Tests: []TestState{}}, `No test is switched on.`, 0},
	} {
		ans := StateAnswer("id", "tenant", "question", c.state, now)
		if ans.RootCause != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, ans.RootCause, c.want)
		}
		if len(ans.Evidence) != c.cites || len(ans.RootCauseCitations) != c.cites || ans.RootCauseGrounded != (c.cites > 0) {
			t.Errorf("%s: %d items of evidence, %d citations, grounded %v", name, len(ans.Evidence), len(ans.RootCauseCitations), ans.RootCauseGrounded)
		}
		if len(groundFindings(ans.Findings, ans.Evidence)) != len(ans.Findings) {
			t.Errorf("%s: a statement cites nothing", name)
		}
	}
	first := StateAnswer("id", "tenant", "question", State{Tests: []TestState{works, fails}}, now)
	if first.Evidence[0].Title != "Checkout page" || !strings.HasPrefix(first.Evidence[0].Summary, "Fails: it answered") {
		t.Errorf("what fails comes first: %+v", first.Evidence[0])
	}
}

func TestTheCauseOfTheOnlyFailureIsAdded(t *testing.T) {
	fails := TestState{ID: "t1", Name: "Checkout page", Results: []TestReading{{}}}
	if _, one := (State{Tests: []TestState{fails, fails}}).OnlyFailure(); one {
		t.Error("two failures are not one")
	}
	only, one := State{Tests: []TestState{{Name: "New"}, fails}}.OnlyFailure()
	if !one || only.Name != "Checkout page" {
		t.Fatalf("the only failure is %+v %v", only, one)
	}
	ans := StateAnswer("id", "tenant", "question", State{Tests: []TestState{fails}}, time.Now())
	ans = WithCause(ans, Answer{RootCause: "Most likely root cause: a release.", RootCauseCitations: []Citation{{EvidenceID: "E9"}}, Evidence: []Evidence{{ID: "E9"}},
		InvestigationPlan: []InvestigationStep{{Step: 1}}, Confidence: ConfidenceMedium, Model: "builtin"})
	if !strings.HasSuffix(ans.RootCause, "Most likely root cause: a release.") || len(ans.Evidence) != 2 || len(ans.InvestigationPlan) != 1 || ans.Confidence != ConfidenceMedium {
		t.Fatalf("answer with its cause: %+v", ans)
	}
}
