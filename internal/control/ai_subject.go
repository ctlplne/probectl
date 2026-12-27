// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// thingsIn finds what a question names: tests and agents by their names or targets, agents by the place that they
// stand in, and tests by a part of their name, as "the checkout" names "Shop checkout", or by their kind, as "calls" do.
func thingsIn(question string, tests []store.Test, agents []store.Agent) named {
	out := namedThings(question, tests, agents)
	if len(out.tests) > 0 && !slices.ContainsFunc(out.tests, func(t store.Test) bool { return slices.Contains(out.words, t.Name) }) && len(out.agents) > 0 {
		return out // an agent, with all that it measures
	}
	asked := words(question)
	place, at := placeIn(asked, agents)
	if out.named() {
		if len(out.from) == 0 && len(out.agents) == 0 && place != "" {
			out.from, out.words = at, append(out.words, "from "+place)
		}
		return out
	}
	phrase := words(ai.SubjectPhrase(question))
	if part := partIn(phrase, tests); len(part) > 0 {
		out.words, out.tests = []string{strings.Join(part, " ")}, testsWith(part, tests)
		// "Can office B be reached from office A?" is about the test between both.
		if between := testsWith(place2(asked, part, out.tests), out.tests); len(between) > 0 {
			out.tests = between
		}
		if place != "" && !strings.EqualFold(place, out.words[0]) {
			out.from = at
		}
		return out
	}
	if place != "" {
		out.words, out.from, out.byPlace = []string{place}, at, true
		out.agents = slices.DeleteFunc(slices.Clone(agents), func(a store.Agent) bool { return !slices.Contains(at, a.ID) })
		out.tests = slices.DeleteFunc(slices.Clone(tests), func(t store.Test) bool {
			taking := participants(t)
			return taking != nil && !slices.ContainsFunc(at, func(id string) bool { return slices.Contains(taking, id) })
		})
		return out
	}
	for _, kind := range testKinds {
		if kind.said.MatchString(strings.ToLower(question)) {
			if some := slices.DeleteFunc(slices.Clone(tests), func(t store.Test) bool { return !kind.is(t) }); len(some) > 0 {
				out.words, out.tests = []string{kind.name}, some
				return out
			}
		}
	}
	return out
}

var testKinds = []struct {
	name string
	said *regexp.Regexp
	is   func(store.Test) bool
}{
	{"calls", regexp.MustCompile(`\b(?:calls?|call quality|voice|voip|telephony|phones?)\b`), func(t store.Test) bool {
		return t.Type == "voice" || t.Type == "sip" || t.Type == testspec.AgentType && t.Params[testspec.MeasureParam] == testspec.MeasureVoice
	}},
	{"names", regexp.MustCompile(`\b(?:dns|name (?:servers?|resolution|lookups?)|names? (?:are|be) (?:resolved|looked up))\b`), func(t store.Test) bool { return t.Type == "dns" }},
	{"web pages", regexp.MustCompile(`\b(?:web ?sites?|web ?pages?)\b`), func(t store.Test) bool {
		return t.Type == "http" || strings.HasPrefix(t.Type, "browser")
	}},
}

func words(text string) []string {
	return strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// runIn says whether some words stand in others, one after another.
func runIn(run, in []string) bool {
	if len(run) == 0 {
		return false
	}
	for i := 0; i+len(run) <= len(in); i++ {
		if slices.Equal(run, in[i:i+len(run)]) {
			return true
		}
	}
	return false
}

func testsWith(part []string, tests []store.Test) []store.Test {
	var out []store.Test
	for _, t := range tests {
		if runIn(part, words(t.Name)) {
			out = append(out, t)
		}
	}
	return out
}

// partIn is the longest run of words of a phrase that stands in the name of a test. A single short or common word is
// in too many names to mean one.
func partIn(phrase []string, tests []store.Test) []string {
	for n := len(phrase); n > 0; n-- {
		for i := 0; i+n <= len(phrase); i++ {
			run := phrase[i : i+n]
			if n == 1 && (len(run[0]) < 3 || smallWords[run[0]]) || slices.IndexFunc(run, func(w string) bool { return !smallWords[w] }) < 0 {
				continue
			}
			if len(testsWith(run, tests)) > 0 {
				return run
			}
		}
	}
	return nil
}

// place2 is another run of at least two words of the question that stands in the names of the tests found so far.
func place2(asked, part []string, tests []store.Test) []string {
	for i := 0; i+2 <= len(asked); i++ {
		if run := asked[i : i+2]; !slices.Equal(run, part) && !runIn(run, part) && !smallWords[run[0]] && len(testsWith(run, tests)) > 0 {
			return run
		}
	}
	return nil
}

// placeIn finds the place that a question names among those of the agents, and who stands there. The label "office-b"
// is what people call office B.
func placeIn(asked []string, agents []store.Agent) (place string, at []string) {
	for _, a := range agents {
		site := words(a.Labels["site"])
		if !runIn(site, asked) || len(site) == 1 && smallWords[site[0]] {
			continue
		}
		if name := strings.Join(site, " "); place == "" || len(name) > len(place) {
			place, at = name, []string{a.ID}
		} else if name == place {
			at = append(at, a.ID)
		}
	}
	return place, at
}

const (
	troublesTold = 3
	usualSpan    = 24 * time.Hour
)

// answerSubject answers a question about something by its name: how it is, what was wrong with it in the time that the
// question means, and why. What has no name here is not known, and a question about nothing that a network does cannot
// be answered. It is not ok for a question about the network as a whole or about an address, which the analysis answers.
func (s *Server) answerSubject(ctx context.Context, r *http.Request, p *auth.Principal, q ai.Question) (ai.Answer, bool) {
	if s.pool == nil || hasSubjectAnchor(q.Subject) || !q.Range.Start.IsZero() || !q.Range.End.IsZero() {
		return ai.Answer{}, false
	}
	mayTests, mayAgents, mayIncidents := s.permitted(ctx, p, permTestRead), s.permitted(ctx, p, permAgentRead), s.permitted(ctx, p, permIncidentRead)
	var tests []store.Test
	var refusals []store.AgentTestRefusal
	var agents []store.Agent
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		if mayTests {
			if tests, err = (store.Tests{}).ListPage(ctx, sc, "", subjectTestScan); err != nil {
				return err
			}
			if refusals, err = (store.Agents{}).TestRefusals(ctx, sc); err != nil {
				return err
			}
		}
		if mayAgents {
			agents, err = allAgents(ctx, sc)
		}
		return err
	}); err != nil {
		s.log.Warn("what a question names could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	things, phrase := thingsIn(q.Text, tests, agents), ai.SubjectPhrase(q.Text)
	known := things.named() && !things.byPlace && (phrase != "" || ai.AsksWhy(q.Text))
	switch {
	case !s.analyzer.Builtin() && !ai.InEnglish(q.Text):
		return ai.Answer{}, false // a model may read it
	case !known && !ai.AboutNetwork(q.Text) && !ai.WantsState(q.Text):
		return ai.CannotKnow(ai.NewAnswerID(), p.TenantID, q.Text, examples(tests)), true
	case things.named():
		// Why an address fails may lie in the network around it, such as somebody else's announcement of it. The analysis
		// knows the ways there and the routes, and the test of that address does not.
		if !mayIncidents || ai.AsksWhy(q.Text) && onlyAddresses(things.words) {
			return ai.Answer{}, false
		}
	case phrase != "" && mayTests && mayAgents && !ai.NamesSomething(q.Text) && !s.deviceNamed(p.TenantID, phrase):
		return ai.UnknownSubject(ai.NewAnswerID(), p.TenantID, q.Text, phrase, namesOfSome(tests, agents)), true
	default:
		return ai.Answer{}, false
	}
	now := time.Now()
	span, timed := ai.SpanOf(q.Text, now, time.UTC)
	if !timed {
		span = ai.Span{From: now.Add(-usualSpan), To: now, Words: "in the last 24 hours"}
	}
	ids := make([]string, len(things.tests))
	for i, t := range things.tests {
		ids[i] = t.ID
	}
	var troubles []store.Trouble
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		troubles, err = (store.Incidents{}).TroublesOf(ctx, sc, ids, things.from, span.From, span.To, troublesTold)
		return err
	}); err != nil {
		s.log.Warn("the troubles of something that a question names could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	state := ai.State{Named: things.words, Agents: agentStates(things.agents)}
	if s.latestResults != nil {
		state.Tests = testStates(things.tests, s.latestResults.measurements(p.TenantID), refusals, agents, things.from, now)
	}
	told := make([]ai.Trouble, len(troubles))
	for i, t := range troubles {
		told[i] = ai.Trouble{ID: t.ID, Title: t.Title, Severity: t.Severity, Cause: t.Cause, From: t.From, To: t.To, Over: t.Over, Said: t.Said}
	}
	ans := ai.TroubleAnswer(ai.NewAnswerID(), p.TenantID, q.Text, state, told, span, now)
	// The incident may know no common cause. Then something that was changed before it is a suspect.
	if len(troubles) > 0 && troubles[0].Cause == "" && troubles[0].Mostly && ai.AsksWhy(q.Text) {
		if analysis, err := s.analyzer.Analyze(ctx, p, ai.Question{Text: q.Text, Subject: map[string]string{"incident_id": troubles[0].ID}}); err == nil {
			ans = ai.Suspect(ans, analysis)
		}
	}
	return ans, true
}

// onlyAddresses says whether a question names a thing by nothing but its address.
func onlyAddresses(words []string) bool {
	return len(words) > 0 && !slices.ContainsFunc(words, func(w string) bool { _, err := netip.ParseAddr(w); return err != nil })
}

// deviceNamed says whether a phrase names a device. The analysis knows those.
func (s *Server) deviceNamed(tenant, phrase string) bool {
	asked := words(phrase)
	for _, name := range deviceNames(s.topo, tenant) {
		if runIn(words(name), asked) {
			return true
		}
	}
	return false
}

func examples(tests []store.Test) []string {
	out := []string{"“What is wrong right now?”"}
	if i := slices.IndexFunc(tests, func(t store.Test) bool { return t.Type != testspec.AgentType }); i >= 0 {
		out = append(out, "“Why was "+tests[i].Name+" slow today?”")
	}
	return append(out, "“What changed today?”")
}

func namesOfSome(tests []store.Test, agents []store.Agent) []string {
	const some = 4
	var out []string
	for _, t := range tests[:min(len(tests), some)] {
		out = append(out, t.Name)
	}
	for _, a := range agents[:min(len(agents), some)] {
		if a.Name != "" {
			out = append(out, a.Name)
		}
	}
	return out
}
