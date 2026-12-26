// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// answerState answers a question about how things are now from the tenant's own tests, agents and
// open incidents: each only for somebody who may read it. It is not ok when the question names
// nothing that is known here, so that the analysis can look further.
func (s *Server) answerState(ctx context.Context, r *http.Request, p *auth.Principal, q ai.Question) (ai.Answer, bool) {
	asked, ok := ai.AsksForState(q.Text)
	if !ok || s.pool == nil || hasSubjectAnchor(q.Subject) || !q.Range.Start.IsZero() || !q.Range.End.IsZero() {
		return ai.Answer{}, false
	}
	mayTests, mayAgents := s.permitted(ctx, p, permTestRead), s.permitted(ctx, p, permAgentRead)
	mayIncidents := asked.All && asked.Incidents && s.permitted(ctx, p, permIncidentRead)
	span, timed := ai.SpanOf(q.Text, time.Now(), time.UTC)
	var ended []incident.Incident
	var tests []store.Test
	var refusals []store.AgentTestRefusal
	var agents []store.Agent
	var incidents []incident.Incident
	err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		if mayTests {
			if tests, err = (store.Tests{}).ListPage(ctx, sc, "", subjectTestScan); err != nil {
				return err
			}
			if refusals, err = (store.Agents{}).TestRefusals(ctx, sc); err != nil {
				return err
			}
		}
		if mayAgents {
			if agents, err = allAgents(ctx, sc); err != nil {
				return err
			}
		}
		if mayIncidents {
			if incidents, err = (store.Incidents{}).OpenIncidents(ctx, sc); err == nil && timed {
				ended, err = (store.Incidents{}).EndedIn(ctx, sc, span.From, span.To)
			}
			if err == nil {
				err = inTime(ctx, sc, append(pointersTo(incidents), pointersTo(ended)...)...)
			}
		}
		return err
	})
	if err != nil {
		s.log.Warn("a question about the state of things could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	var latest []measurement
	if mayTests && s.latestResults != nil {
		latest = s.latestResults.measurements(p.TenantID)
	}
	now := time.Now()
	state := ai.State{More: len(tests) == subjectTestScan, Speed: asked.Speed}
	things := thingsIn(q.Text, tests, agents)
	switch {
	case things.named() && timed:
		return ai.Answer{}, false // how it was in that time tells answerSubject
	case things.named():
		state.Named = things.words
		state.Tests = testStates(things.tests, latest, refusals, agents, things.from, now)
		state.Agents = agentStates(things.agents)
	case !asked.All, ai.NamesSomething(q.Text): // it is about something else
		return ai.Answer{}, false
	default:
		if asked.Tests && mayTests {
			state.Tests = testStates(tests, latest, refusals, agents, nil, now)
		}
		if asked.Agents && mayAgents {
			state.Agents = agentStates(agents)
		}
		if mayIncidents {
			state.Incidents = incidentStates(incidents)
			if timed {
				state.Ended, state.During = incidentStates(ended), span.Words
			}
		}
	}
	if state.Tests == nil && state.Agents == nil && state.Incidents == nil {
		return ai.Answer{}, false
	}
	ans := ai.StateAnswer(ai.NewAnswerID(), p.TenantID, q.Text, state, now)
	if fails, one := state.OnlyFailure(); asked.Why && one && fails.Kind != testspec.AgentType {
		cause, err := s.analyzer.Analyze(ctx, p, ai.Question{
			Text: "Why is " + fails.Name + " failing?", Subject: map[string]string{"target": testHost(fails.Target)},
		})
		if err == nil && cause.RootCauseGrounded {
			ans = ai.WithCause(ans, cause)
		}
	}
	return ans, true
}

func incidentStates(incidents []incident.Incident) []ai.IncidentState {
	out := make([]ai.IncidentState, len(incidents))
	for i, inc := range incidents {
		out[i] = ai.IncidentState{ID: inc.ID, Title: inc.Title, Severity: string(inc.Severity), Started: inc.StartedAt, Recovered: cmp.Or(inc.RecoveredAt, inc.ResolvedAt)}
		if inc.Cause != nil {
			out[i].Cause = inc.Cause.Summary
		}
	}
	return out
}

func allAgents(ctx context.Context, sc tenancy.Scope) ([]store.Agent, error) {
	var out []store.Agent
	after := ""
	for range agentLivenessPages {
		page, err := (store.Agents{}).ListPage(ctx, sc, after, store.DefaultAgentPageSize)
		if err != nil || len(page) == 0 {
			return out, err
		}
		out, after = append(out, page...), page[len(page)-1].ID
	}
	return out, nil
}

// named is what a question names: tests by their name, their target or the agents between which
// they run, or agents alone.
type named struct {
	tests  []store.Test
	agents []store.Agent
	// agentsNamed are all agents whose names are in the question, also where agents holds none of them.
	agentsNamed []store.Agent
	from        []string // only the results of these agents are asked for; without one, those of all
	byPlace     bool     // only the place where agents stand is named
	words       []string
}

func (n named) named() bool { return len(n.tests) > 0 || len(n.agents) > 0 }

// namedThings finds them in the question. A longer name goes first and is then taken out, so
// that "Checkout page" does not also name the test "Checkout".
func namedThings(question string, tests []store.Test, agents []store.Agent) named {
	text := strings.ToLower(question)
	take := func(name string, atLeast int) bool {
		name = strings.ToLower(strings.TrimSpace(name))
		if len(name) < atLeast || smallWords[name] {
			return false
		}
		word := regexp.MustCompile(`(^|[^a-z0-9_.-])` + regexp.QuoteMeta(name) + `($|[^a-z0-9_-])`)
		if !word.MatchString(text) {
			return false
		}
		text = word.ReplaceAllString(text, "$1 $2")
		return true
	}
	var out named
	byLength := slices.Clone(tests)
	slices.SortStableFunc(byLength, func(a, b store.Test) int { return cmp.Compare(len(b.Name), len(a.Name)) })
	for _, t := range byLength {
		if take(t.Name, 3) {
			out.tests, out.words = append(out.tests, t), append(out.words, t.Name)
		}
	}
	if len(out.tests) > 0 {
		return out
	}
	hosts := map[string]bool{}
	for _, t := range tests {
		host := testHost(t.Target)
		if t.Type == testspec.AgentType || host == "" {
			continue
		}
		if !hosts[host] && take(host, 3) {
			hosts[host], out.words = true, append(out.words, host)
		}
		if hosts[host] {
			out.tests = append(out.tests, t)
		}
	}
	var ends []store.Agent
	agentsByLength := slices.Clone(agents)
	slices.SortStableFunc(agentsByLength, func(a, b store.Agent) int { return cmp.Compare(len(b.Name), len(a.Name)) })
	for _, a := range agentsByLength {
		if take(a.Name, 2) {
			ends, out.words = append(ends, a), append(out.words, a.Name)
		}
	}
	out.agentsNamed = ends
	switch {
	case len(ends) == 0:
	case len(out.tests) > 0 && len(ends) == 1: // "is example.com up from branch?"
		out.from = []string{ends[0].ID}
	case len(ends) == 1:
		out.agents, out.from = ends, []string{ends[0].ID}
		for _, t := range tests {
			if t.Type != testspec.AgentType || slices.Contains(participants(t), ends[0].ID) {
				out.tests = append(out.tests, t)
			}
		}
	default:
		for _, t := range tests {
			taking := participants(t)
			if !slices.ContainsFunc(ends, func(a store.Agent) bool { return !slices.Contains(taking, a.ID) }) {
				out.tests = append(out.tests, t)
			}
		}
		for _, a := range ends { // an agent that is gone explains the rest
			if a.Status != "online" || len(out.tests) == 0 {
				out.agents = append(out.agents, a)
			}
		}
	}
	return out
}

// smallWords are names that would match in every question.
var smallWords = map[string]bool{
	"is": true, "it": true, "to": true, "at": true, "in": true, "on": true, "or": true, "of": true, "ok": true, "up": true, "my": true, "and": true, "the": true,
	"test": true, "tests": true, "agent": true, "agents": true, "path": true, "down": true, "all": true, "are": true, "how": true, "fast": true, "slow": true, "between": true, "from": true,
}

// participants are the agents of a test from agent to agent, and nobody for any other.
func participants(t store.Test) []string {
	if t.Type != testspec.AgentType {
		return nil
	}
	between, err := testspec.ParseAgentTest(t.Target, t.Params)
	if err != nil {
		return nil
	}
	return append([]string{between.Target}, between.Sources...)
}

// refusedWords say why no agent runs a test.
var refusedWords = map[string]string{
	"private_target":        "it asks an address inside your network, which it may not do yet",
	"needs_browser":         "it needs an agent with a browser",
	"peer_address_unknown":  "the agent at the far end has given no address",
	"call_port_unavailable": "another program uses its port",
}

// testStates joins tests with the newest result of each agent, as the list of tests does. A
// result that three runs should have followed says nothing about now. With from, only the
// results of those agents count, and a test that none of them runs is left out.
func testStates(tests []store.Test, latest []measurement, refusals []store.AgentTestRefusal, agents []store.Agent, from []string, now time.Time) []ai.TestState {
	names := make(map[string]string, len(agents))
	for _, a := range agents {
		names[a.ID] = cmp.Or(a.Name, a.Hostname)
	}
	results := map[string][]measurement{}
	for _, m := range latest {
		id := m.Attributes[otel.AttrTestID]
		results[id] = append(results[id], m)
	}
	out := make([]ai.TestState, 0, len(tests))
	for _, t := range tests {
		state := ai.TestState{ID: t.ID, Name: t.Name, Kind: t.Type, Target: t.Target, Off: !t.Enabled}
		if check := runCheck(t, refusals); check.State != runCheckOK {
			state.Refused = cmp.Or(refusedWords[check.Reason], strings.ReplaceAll(check.Reason, "_", " "))
		}
		between := participants(t)
		tooOld := now.Add(-silentAfter(time.Duration(t.IntervalSeconds) * time.Second))
		var newest time.Time
		for _, rv := range results[t.ID] {
			if len(from) > 0 && !slices.Contains(from, rv.AgentID) && between == nil {
				continue
			}
			if rv.ObservedAt.Before(tooOld) {
				if rv.ObservedAt.After(state.Last) {
					state.Last = rv.ObservedAt
				}
				continue
			}
			state.Results = append(state.Results, ai.TestReading{Agent: names[rv.AgentID], Works: rv.Success, Millis: latencyOf(rv.ResultView), Loss: resultLoss(rv.ResultView), Poor: rv.poor(now), At: rv.ObservedAt,
				Low: inMillis(rv.whole.at(0.1)), High: inMillis(rv.whole.at(0.9)), Since: rv.since, SinceSeen: rv.changed})
			if !rv.Success && rv.Error != "" && !rv.ObservedAt.Before(newest) {
				state.Problem, newest = alert.PlainFailure(rv.Error), rv.ObservedAt
			}
		}
		if len(from) > 0 && between == nil && len(state.Results) == 0 && state.Last.IsZero() {
			continue
		}
		slices.SortFunc(state.Results, func(a, b ai.TestReading) int { return cmp.Compare(a.Agent, b.Agent) })
		out = append(out, state)
	}
	return out
}

func agentStates(agents []store.Agent) []ai.AgentState {
	out := make([]ai.AgentState, 0, len(agents))
	for _, a := range agents {
		state := ai.AgentState{ID: a.ID, Name: cmp.Or(a.Name, a.Hostname), Online: a.Status == "online"}
		if a.LastSeenAt != nil && (state.Online || a.Status == "offline") { // not one that was revoked
			state.LastSeen = *a.LastSeenAt
		}
		out = append(out, state)
	}
	return out
}
