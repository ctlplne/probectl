// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const (
	trafficQuestionWindow = time.Hour
	trafficQuestionTop    = 10
	subjectTestScan       = 500
)

// answerQuestion routes a question before analysis. A traffic question is
// answered from the tenant's flow records, and one about how things are now
// from its tests, agents and incidents; any other question goes to
// root-cause analysis, with a test named in the question resolved to that
// test's host so the evidence is about it rather than the whole tenant.
func (s *Server) answerQuestion(ctx context.Context, r *http.Request, p *auth.Principal, q ai.Question) (ai.Answer, error) {
	if !hasSubjectAnchor(q.Subject) {
		if ai.WantsAction(q.Text) {
			return ai.CannotDo(ai.NewAnswerID(), p.TenantID, q.Text), nil
		}
		if ans, ok := s.answerChanges(ctx, r, p, q); ok {
			return ans, nil
		}
	}
	if ai.IsTrafficQuestion(q.Text) && s.flowStore != nil && s.permitted(ctx, p, permFlowRead) {
		by := ai.TrafficDirection(q.Text)
		rows, err := s.flowStore.TopTalkers(ctx, flowstore.TopQuery{
			TenantID: p.TenantID, By: by, Window: trafficQuestionWindow, Limit: trafficQuestionTop,
		})
		if err == nil {
			traffic := make([]ai.TrafficRow, 0, len(rows))
			for _, row := range rows {
				traffic = append(traffic, ai.TrafficRow{Key: row.Key, Detail: row.Detail, Bytes: row.Bytes, Packets: row.Packets, Flows: row.Flows})
			}
			return ai.TrafficAnswer(ai.NewAnswerID(), p.TenantID, q.Text, by, trafficQuestionWindow, traffic), nil
		}
		s.log.Warn("traffic question: flow read failed; answering by analysis", "error", err)
	}
	if ans, ok := s.answerState(ctx, r, p, q); ok {
		return ans, nil
	}
	if ans, ok := s.answerComparison(ctx, r, p, q); ok {
		return ans, nil
	}
	if ans, ok := s.answerSubject(ctx, r, p, q); ok {
		return ans, nil
	}
	if !hasSubjectAnchor(q.Subject) && s.permitted(ctx, p, permTestRead) {
		if target := s.testNamedIn(r, q.Text); target != "" {
			subject := make(map[string]string, len(q.Subject)+1)
			for k, v := range q.Subject {
				subject[k] = v
			}
			subject["target"] = target
			q.Subject = subject
		}
	}
	return s.analyzer.Analyze(ctx, p, q)
}

func hasSubjectAnchor(subject map[string]string) bool {
	for _, key := range []string{"target", "prefix", "node", "incident_id", "path_test_id"} {
		if subject[key] != "" {
			return true
		}
	}
	return false
}

// permitted is a deny-by-default RBAC+ABAC check for a read the routing makes.
func (s *Server) permitted(ctx context.Context, p *auth.Principal, perm string) bool {
	reason, err := s.decide(ctx, p, perm, auth.RBACGlobal, map[string]string{auth.ResourceTenantKey: p.TenantID})
	return err == nil && reason == auth.DecisionAllowed
}

// testNamedIn returns the host of the tenant test whose name the question
// mentions as a whole word ("why is legacy-tcp failing?"), longest name first.
// Tests are read inside the caller's tenant scope.
func (s *Server) testNamedIn(r *http.Request, question string) string {
	if s.pool == nil {
		return ""
	}
	var tests []store.Test
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		tests, err = store.Tests{}.ListPage(ctx, sc, "", subjectTestScan)
		return err
	}); err != nil {
		return ""
	}
	sort.SliceStable(tests, func(i, j int) bool { return len(tests[i].Name) > len(tests[j].Name) })
	text := strings.ToLower(question)
	for _, t := range tests {
		name := strings.ToLower(strings.TrimSpace(t.Name))
		if len(name) < 3 {
			continue
		}
		if regexp.MustCompile(`(^|[^a-z0-9_.-])` + regexp.QuoteMeta(name) + `($|[^a-z0-9_-])`).MatchString(text) {
			return testHost(t.Target)
		}
	}
	return ""
}

// testHost is the host a test's signals are keyed by.
func testHost(target string) string {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h
	}
	return t
}
