// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

const maxChangesRead = 100

// answerChanges lists what changed in the time that a question means: what was reported to probectl, and the routes and
// paths that it saw change. It named one of them as a "root cause" before, although nobody had asked for one (DPR-1430).
func (s *Server) answerChanges(ctx context.Context, r *http.Request, p *auth.Principal, q ai.Question) (ai.Answer, bool) {
	if !ai.AsksForChanges(q.Text) || s.pool == nil || !s.permitted(ctx, p, permIncidentRead) {
		return ai.Answer{}, false
	}
	now := time.Now()
	span, timed := ai.SpanOf(q.Text, now, time.UTC)
	if !timed {
		span = ai.Span{From: now.Add(-usualSpan), To: now, Words: "in the last 24 hours"}
	}
	reported, err := s.analyzer.Read(ctx, p, ai.Query{Domain: ai.DomainEvents, Selector: map[string]string{"type": "change"}, Range: ai.TimeRange{Start: span.From, End: span.To}, Limit: maxChangesRead})
	if err != nil {
		s.log.Warn("a question about changes could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	var changes []ai.Change
	text := func(row ai.Row, field string) string { said, _ := row[field].(string); return said }
	for _, row := range reported.Rows {
		at, _ := row["occurred_at"].(time.Time)
		if at.Before(span.From) || at.After(span.To) {
			continue
		}
		changes = append(changes, ai.Change{At: at, What: text(row, "title"), Detail: text(row, "summary"), From: text(row, "source"), Plane: "change", Ref: "change:" + text(row, "id")})
	}
	var turns []store.Turn
	if err := s.inTenant(r, func(ctx context.Context, sc tenancy.Scope) (err error) {
		turns, err = (store.Incidents{}).TurnsBetween(ctx, sc, span.From, span.To, maxChangesRead)
		return err
	}); err != nil {
		s.log.Warn("routes and paths that changed could not be read; answering by analysis", "tenant_id", p.TenantID, "error", err)
		return ai.Answer{}, false
	}
	for _, turn := range turns {
		changes = append(changes, ai.Change{At: turn.At, What: turn.Title, Detail: turn.Summary, Plane: turn.Plane, Ref: "incident:" + turn.IncidentID})
	}
	slices.SortStableFunc(changes, func(a, b ai.Change) int { return a.At.Compare(b.At) })
	return ai.ChangesAnswer(ai.NewAnswerID(), p.TenantID, q.Text, span, changes), true
}
