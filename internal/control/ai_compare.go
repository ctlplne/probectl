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
	"slices"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/otel"
	"github.com/ctlplne/probectl/internal/path"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testspec"
)

// answerComparison answers why one agent reaches something slower than another, from what the two
// measured and from the paths that they traced. It is not ok when the question does not name two agents
// and one thing that both measure, so that the analysis can look further.
func (s *Server) answerComparison(ctx context.Context, r *http.Request, p *auth.Principal, q ai.Question) (ai.Answer, bool) {
	if !ai.AsksToCompare(q.Text) || s.pool == nil || s.latestResults == nil || !s.permitted(ctx, p, permTestRead) || !s.permitted(ctx, p, permAgentRead) {
		return ai.Answer{}, false
	}
	var tests []store.Test
	var agents []store.Agent
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		if tests, err = (store.Tests{}).ListPage(ctx, sc, "", subjectTestScan); err != nil {
			return err
		}
		agents, err = allAgents(ctx, sc)
		return err
	}); err != nil {
		s.log.Warn("a comparison could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	tests = slices.DeleteFunc(tests, func(t store.Test) bool { return t.Type == testspec.AgentType })
	things, places := namedThings(q.Text, tests, nil), namedThings(q.Text, nil, agents).agentsNamed
	if len(things.tests) == 0 || len(places) != 2 {
		return ai.Answer{}, false
	}
	now := time.Now()
	measured := s.latestResults.measurements(p.TenantID)
	for _, test := range things.tests {
		var sides []ai.Side
		for _, agent := range places {
			i := slices.IndexFunc(measured, func(m measurement) bool {
				return m.Attributes[otel.AttrTestID] == test.ID && m.AgentID == agent.ID && now.Sub(m.ObservedAt) <= resultAge(m.ResultView)
			})
			if i < 0 {
				break
			}
			sides = append(sides, sideOf(measured[i], cmp.Or(agent.Name, agent.Hostname), s.longestStep(ctx, p, test, agent.ID), now))
		}
		if len(sides) == 2 {
			return ai.CompareAnswer(ai.NewAnswerID(), p.TenantID, q.Text, cmp.Or(testHost(test.Target), test.Name), sides[0], sides[1], now), true
		}
	}
	return ai.Answer{}, false
}

func sideOf(m measurement, agent string, step *ai.Step, now time.Time) ai.Side {
	newest := m.newest(newestRounds, max(newestRounds*interval(m.ResultView), causeNow), now)
	q := qualityOf(newest, m.usual)
	inMillis := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	side := ai.Side{Agent: agent, TestID: m.Attributes[otel.AttrTestID], Works: m.Success, Millis: latencyOf(m.ResultView),
		Way: inMillis(q.way), Usual: inMillis(q.usual), Slower: q.added >= slowerBy, Step: step, At: m.ObservedAt}
	if side.Problem = m.poor(now); !m.Success {
		side.Problem = shortError(alert.PlainFailure(m.Error))
	}
	return side
}

// longestStep is the link that adds the most on an agent's newest path to a test's target, or nil. The
// fastest answer of each station counts, because a busy router answers late and passes on in time.
func (s *Server) longestStep(ctx context.Context, principal *auth.Principal, test store.Test, agent string) *ai.Step {
	if s.pathStore == nil {
		return nil
	}
	p, found, err := s.pathStore.Latest(ctx, principal.TenantID, path.VantageKey(pathHost(test.Target), path.AgentVantage(agent)))
	if err != nil || !found || p == nil {
		return nil
	}
	s.nameHops(ctx, principal, principal.TenantID, p)
	return longestStepOf(p)
}

func longestStepOf(p *path.Path) *ai.Step {
	var longest *ai.Step
	before, from := 0.0, "the agent"
	for _, hop := range p.Hops {
		answered := slices.DeleteFunc(slices.Clone(hop.Nodes), func(n path.HopNode) bool { return n.Received == 0 })
		if len(answered) == 0 {
			continue // a router that keeps silent
		}
		fastest := slices.MinFunc(answered, func(a, b path.HopNode) int { return cmp.Compare(a.RTTMinMs, b.RTTMinMs) })
		to := cmp.Or(fastest.Hostname, fastest.IP)
		if added := fastest.RTTMinMs - before; added > 0 && (longest == nil || added > longest.Millis) {
			longest = &ai.Step{From: from, To: to, Hop: hop.TTL, Millis: added}
		}
		before, from = fastest.RTTMinMs, to
	}
	return longest
}
