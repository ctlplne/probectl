// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/testspec"
)

func TestAQuestionNamesItsTestsByNameTargetOrAgents(t *testing.T) {
	const hq, branch, depot = "10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-000000000002", "10000000-0000-4000-8000-000000000003"
	between := func(name, to, from string) store.Test {
		return store.Test{ID: name, Name: name, Type: testspec.AgentType, Target: to, Params: map[string]string{testspec.SourceAgentsParam: from}, Enabled: true}
	}
	tests := []store.Test{
		{ID: "Checkout", Name: "Checkout", Type: "http", Target: "https://shop.example/", Enabled: true},
		{ID: "Checkout page", Name: "Checkout page", Type: "http", Target: "https://shop.example/pay", Enabled: true},
		{ID: "Resolver", Name: "Resolver", Type: "icmp", Target: "192.0.2.53", Enabled: true},
		between("Branch to HQ", hq, branch), between("Depot to HQ", hq, depot),
	}
	agents := []store.Agent{{ID: hq, Name: "hq", Status: "online"}, {ID: branch, Name: "branch", Status: "online"}, {ID: depot, Name: "depot", Status: "offline"}}
	for question, want := range map[string]struct{ tests, agents, words []string }{
		"Is Checkout page up?":                          {[]string{"Checkout page"}, nil, []string{"Checkout page"}},
		"is checkout ok?":                               {[]string{"Checkout"}, nil, []string{"Checkout"}},
		"How fast is shop.example?":                     {[]string{"Checkout", "Checkout page"}, nil, []string{"shop.example"}},
		"what is the latency to 192.0.2.53?":            {[]string{"Resolver"}, nil, []string{"192.0.2.53"}},
		"Is the path between hq and branch healthy?":    {[]string{"Branch to HQ"}, nil, []string{"branch", "hq"}},
		"Is depot online?":                              {[]string{"Checkout", "Checkout page", "Resolver", "Depot to HQ"}, []string{"depot"}, []string{"depot"}},
		"Is the path between hq and depot healthy?":     {[]string{"Depot to HQ"}, []string{"depot"}, []string{"depot", "hq"}},
		"Is the path between branch and depot healthy?": {nil, []string{"branch", "depot"}, []string{"branch", "depot"}},
		"Is everything ok?":                             {},
	} {
		got := namedThings(question, tests, agents)
		var gotTests, gotAgents []string
		for _, test := range got.tests {
			gotTests = append(gotTests, test.ID)
		}
		for _, agent := range got.agents {
			gotAgents = append(gotAgents, agent.Name)
		}
		slices.Sort(gotTests)
		slices.Sort(want.tests)
		slices.Sort(got.words)
		slices.Sort(gotAgents)
		if !slices.Equal(gotTests, want.tests) || !slices.Equal(gotAgents, want.agents) || !slices.Equal(got.words, want.words) {
			t.Errorf("%q names tests %v, agents %v, words %v; want %+v", question, gotTests, gotAgents, got.words, want)
		}
	}
}

func TestTheStateOfATestComesFromEachAgentsNewestResult(t *testing.T) {
	now := time.Now()
	lossless := map[string]float64{"loss.ratio": 0, "rtt.avg.ms": 4}
	result := func(test, agent string, ok bool, message string, at time.Time) ResultView {
		return ResultView{AgentID: agent, Type: "http", Success: ok, Error: message, Metrics: lossless, Attributes: map[string]string{otel.AttrTestID: test}, ObservedAt: at}
	}
	tests := []store.Test{
		{ID: "t1", Name: "Shop", Type: "http", Target: "https://shop.example/", Enabled: true},
		{ID: "t2", Name: "Inside", Type: "icmp", Target: "10.0.0.1", Enabled: true},
	}
	latest := []ResultView{
		result("t1", "a1", false, "unexpected HTTP status 404 (want 200-399)", now), result("t1", "a1x", true, "", now), result("other", "a1", true, "", now),
	}
	agents := []store.Agent{{ID: "a1", Name: "hq", Status: "online"}, {ID: "a1x", Name: "branch", Status: "online"}}
	states := testStates(tests, resultsOf("t", latest...).measurements("t"), nil, agents, nil, now)
	if len(states) != 2 || states[0].Problem != "it answered with status 404, expected was 200-399" || len(states[0].Results) != 2 ||
		states[0].Results[0].Agent != "branch" || states[0].Results[1].Works || states[1].Refused != refusedWords["private_target"] {
		t.Fatalf("states: %+v", states)
	}
	if only := testStates(tests, resultsOf("t", latest...).measurements("t"), nil, agents, []string{"a1x"}, now); len(only) != 1 || len(only[0].Results) != 1 || !only[0].Results[0].Works || only[0].Problem != "" {
		t.Fatalf("one agent's own results: %+v", only)
	}
	if late := testStates(tests, resultsOf("t", latest...).measurements("t"), nil, agents, nil, now.Add(time.Hour)); len(late[0].Results) != 0 || !late[0].Last.Equal(now) {
		t.Fatalf("an hour later none of it says how things are: %+v", late[0])
	}
	seen := now.Add(-time.Hour)
	got := agentStates([]store.Agent{{ID: "a", Hostname: "host-a", Status: "offline", LastSeenAt: &seen}, {ID: "b", Name: "b", Status: "revoked", LastSeenAt: &seen}})
	if got[0] != (ai.AgentState{ID: "a", Name: "host-a", LastSeen: seen}) || !got[1].LastSeen.IsZero() {
		t.Fatalf("agents: %+v", got)
	}
}

// A model with more patience than a fixed budget of the server ended in an error page after 90 seconds, and the rules that
// should have answered in its place had no time left (DPR-1433).
func TestAnAnswerMayTakeAsLongAsTheModelIsGiven(t *testing.T) {
	for model, want := range map[time.Duration]time.Duration{0: 90 * time.Second, 20 * time.Second: 90 * time.Second, 3 * time.Minute: 3*time.Minute + 30*time.Second} {
		if got := (&Server{cfg: &config.Config{AIModelTimeout: model}}).aiAnswerBudget(); got != want {
			t.Errorf("a model with %s: the answer may take %s, want %s", model, got, want)
		}
	}
}
