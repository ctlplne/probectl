// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// AIReplays keeps the answer to an AI question that was sent with an
// idempotency key, for a repeat of the same request. Row security confines
// every row to the caller's tenant.
type AIReplays struct{}

// AIReplay is what is known about a key that was used before.
type AIReplay struct {
	RequestHash, AccessHash []byte
	AnswerID                string
	Answer                  string // sealed; empty while the first request is being answered
}

// Claim takes a key for lease and returns nil, or returns what is known about
// the key if it was taken before and has not expired.
func (AIReplays) Claim(ctx context.Context, s tenancy.Scope, key, request, access []byte, lease time.Duration) (*AIReplay, error) {
	tenant := s.Tenant.String()
	if _, err := s.Q.Exec(ctx, `DELETE FROM ai_answer_replays WHERE tenant_id = $1 AND expires_at <= clock_timestamp()`, tenant); err != nil {
		return nil, err
	}
	tag, err := s.Q.Exec(ctx, `INSERT INTO ai_answer_replays (tenant_id, key_hash, request_hash, access_hash, expires_at)
		VALUES ($1, $2, $3, $4, clock_timestamp() + $5::interval) ON CONFLICT (tenant_id, key_hash) DO NOTHING`,
		tenant, key, request, access, lease)
	if err != nil || tag.RowsAffected() == 1 {
		return nil, err
	}
	var r AIReplay
	err = s.Q.QueryRow(ctx, `SELECT request_hash, access_hash, answer_id, answer FROM ai_answer_replays WHERE tenant_id = $1 AND key_hash = $2`,
		tenant, key).Scan(&r.RequestHash, &r.AccessHash, &r.AnswerID, &r.Answer)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAIReplayGone
	}
	return &r, err
}

// ErrAIReplayGone reports a key that was given back while it was being read.
var ErrAIReplayGone = errors.New("store: the key was given back a moment ago")

// Keep stores the sealed answer for a claimed key.
func (AIReplays) Keep(ctx context.Context, s tenancy.Scope, key []byte, answerID, sealed string, window time.Duration) error {
	_, err := s.Q.Exec(ctx, `UPDATE ai_answer_replays SET answer_id = $3, answer = $4, expires_at = clock_timestamp() + $5::interval
		WHERE tenant_id = $1 AND key_hash = $2`, s.Tenant.String(), key, answerID, sealed, window)
	return err
}

// Release gives a key back.
func (AIReplays) Release(ctx context.Context, s tenancy.Scope, key []byte) error {
	_, err := s.Q.Exec(ctx, `DELETE FROM ai_answer_replays WHERE tenant_id = $1 AND key_hash = $2`, s.Tenant.String(), key)
	return err
}
