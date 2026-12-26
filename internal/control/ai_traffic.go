// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

const (
	trafficQuestionWindow = time.Hour
	trafficQuestionSpan   = 24 * time.Hour // the longest that a question may ask for
	trafficQuestionTop    = 5
)

// answerTraffic tells who sends or receives the most, at the place and in the time that a question names. "Who uses the
// line at office A?" was answered with the senders of the whole company (DPR-1430).
func (s *Server) answerTraffic(ctx context.Context, p *auth.Principal, q ai.Question) (ai.Answer, bool) {
	if !ai.IsTrafficQuestion(q.Text) || s.flowStore == nil || !s.permitted(ctx, p, permFlowRead) {
		return ai.Answer{}, false
	}
	now := time.Now()
	span, timed := ai.SpanOf(q.Text, now, time.UTC)
	if !timed || span.To.Sub(span.From) > trafficQuestionSpan {
		span = ai.Span{From: now.Add(-trafficQuestionWindow), To: now, Words: "in the last hour"}
	}
	query := flowstore.TopQuery{TenantID: p.TenantID, Window: span.To.Sub(span.From), Now: span.To, Limit: trafficQuestionTop}
	sites, err := s.flowSites(ctx, p.TenantID)
	if err != nil {
		s.log.Warn("a question about traffic: the sites of the routers could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	where, asked := "", words(q.Text)
	for _, site := range sites.sites {
		if name := words(site); runIn(name, asked) && len(site) > len(where) {
			where = site
		}
	}
	if where != "" {
		query.Sites, query.Filters = sites.sites, []flowstore.Filter{{Field: flowstore.FilterSite, Value: where}}
		where = "at " + where
	}
	var rankings []ai.TrafficRanking
	for _, by := range ai.TrafficDirections(q.Text) {
		query.By = by
		rows, err := s.flowStore.TopTalkers(ctx, query)
		if err != nil {
			s.log.Warn("a question about traffic could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
			return ai.Answer{}, false
		}
		s.nameAddresses(ctx, p.TenantID, by, rows)
		ranking := ai.TrafficRanking{By: by}
		for _, row := range rows {
			ranking.Rows = append(ranking.Rows, ai.TrafficRow{Key: row.Key, Name: row.Name, Detail: row.Detail, Bytes: row.Bytes, Packets: row.Packets, Flows: row.Flows})
		}
		rankings = append(rankings, ranking)
	}
	return ai.TrafficAnswer(ai.NewAnswerID(), p.TenantID, q.Text, rankings, where, span.Words), true
}
