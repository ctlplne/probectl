// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// AIFeedback persists answer feedback for the AI assistant (S24, F13). It is
// tenant-scoped by RLS: the tenant_isolation policy on ai_feedback confines every
// row to its tenant (F50), so a write can never land in — and a read can never
// see — another tenant's feedback.
type AIFeedback struct{}

// AIFeedbackInput is a validated feedback row to persist (the handler maps the
// request + principal onto it).
type AIFeedbackInput struct {
	AnswerID string
	Question string
	Rating   string
	Comment  string
	UserID   string
}

// Save inserts a feedback row within the caller's tenant scope.
func (AIFeedback) Save(ctx context.Context, s tenancy.Scope, in AIFeedbackInput) error {
	if _, err := s.Q.Exec(ctx,
		`INSERT INTO ai_feedback (tenant_id, answer_id, question, rating, comment, user_id)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		s.Tenant.String(), in.AnswerID, in.Question, in.Rating, in.Comment, in.UserID); err != nil {
		return mapWriteErr("ai_feedback", err)
	}
	return nil
}

// PruneOlderThan deletes this tenant's feedback older than the answers'
// retention window, returning how many rows were removed.
func (AIFeedback) PruneOlderThan(ctx context.Context, s tenancy.Scope, retention time.Duration) (int64, error) {
	tag, err := s.Q.Exec(ctx,
		`DELETE FROM ai_feedback WHERE tenant_id = $1 AND created_at < clock_timestamp() - make_interval(secs => $2)`,
		s.Tenant.String(), retention.Seconds())
	if err != nil {
		return 0, mapWriteErr("ai_feedback", err)
	}
	return tag.RowsAffected(), nil
}
