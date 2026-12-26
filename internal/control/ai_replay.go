// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

const (
	aiReplayWindow       = 10 * time.Minute
	maxIdempotencyKeyLen = 200
	maxAIReplayBytes     = 1 << 20
)

// aiRepeat is one AI question that carries an Idempotency-Key. The first
// request with a key is answered; a repeat of it by the same person, after a
// lost response for example, gets that answer and is counted once. All methods
// accept nil: a question without a key.
type aiRepeat struct {
	s        *Server
	r        *http.Request
	tenantID string
	key      []byte // hash of who asks and their key
	first    *store.AIReplay
	kept     bool
}

// claimAIQuestion takes the request's key, or finds the answer it already has.
func (s *Server) claimAIQuestion(r *http.Request, p *auth.Principal, req askRequest) (*aiRepeat, error) {
	key := r.Header.Get("Idempotency-Key")
	if key == "" || s.pool == nil {
		return nil, nil
	}
	if len(key) > maxIdempotencyKeyLen || strings.ContainsFunc(key, func(c rune) bool { return c > unicode.MaxASCII || !unicode.IsPrint(c) }) {
		return nil, apierror.Validation("Idempotency-Key must be 1 to 200 printable characters")
	}
	hash := func(v any) []byte {
		raw, _ := json.Marshal(v) // plain strings, maps and booleans: this cannot fail
		return crypto.Hash(raw)
	}
	q := &aiRepeat{s: s, r: r, tenantID: p.TenantID, key: hash([]string{"ai.ask", p.UserID, p.Email, key})}
	request := hash(req)
	// Whoever has lost a right since the first answer must not get that answer.
	grants := slices.Clone(p.PermissionGrants)
	slices.SortFunc(grants, func(a, b auth.PermissionGrant) int {
		return cmp.Or(cmp.Compare(a.Permission, b.Permission), cmp.Compare(a.ScopeType, b.ScopeType), cmp.Compare(a.ScopeID, b.ScopeID))
	})
	access := hash(map[string]any{"permissions": p.Permissions, "grants": grants, "attributes": p.Attributes})
	first, err := q.claim(request, access)
	if errors.Is(err, store.ErrAIReplayGone) {
		first, err = q.claim(request, access)
	}
	if err == nil && first != nil && first.Answer != "" && !bytes.Equal(first.AccessHash, access) {
		q.giveBack()
		first, err = q.claim(request, access)
	}
	switch {
	case err != nil:
		s.log.Warn("ai: the idempotency key could not be read", "tenant_id", p.TenantID, "error", err)
		return nil, apierror.Unavailable("the AI assistant is temporarily unavailable")
	case first != nil && !bytes.Equal(first.RequestHash, request):
		return nil, apierror.Validation("this Idempotency-Key was used for a different question")
	case first != nil && first.Answer == "":
		return nil, apierror.Conflict("this question is still being answered; send it again in a moment")
	}
	q.first = first
	return q, nil
}

func (q *aiRepeat) claim(request, access []byte) (first *store.AIReplay, err error) {
	err = q.inTenant(q.r.Context(), func(ctx context.Context, sc tenancy.Scope) (err error) {
		first, err = (store.AIReplays{}).Claim(ctx, sc, q.key, request, access, q.s.aiAnswerBudget())
		return err
	})
	return first, err
}

func (q *aiRepeat) inTenant(ctx context.Context, fn func(context.Context, tenancy.Scope) error) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(q.tenantID)), q.s.pool, fn)
}

func (q *aiRepeat) seal() []byte { return []byte("ai-answer-replay:" + hex.EncodeToString(q.key)) }

// usageID is what the question is counted under: the key, so that a repeat adds
// nothing, or the answer when there is no key.
func (q *aiRepeat) usageID(answerID string) string {
	if q == nil {
		return answerID
	}
	return "ai.ask:" + hex.EncodeToString(q.key)
}

// replay serves the first answer, if there is one. The disclosure is audited
// like the first.
func (q *aiRepeat) replay(w http.ResponseWriter, p *auth.Principal, question string) (served bool, err error) {
	if q == nil || q.first == nil {
		return false, nil
	}
	body, err := tenantcrypto.Open(q.r.Context(), q.tenantID, q.first.Answer, q.seal())
	if err != nil {
		q.s.log.Warn("ai: a kept answer could not be opened", "tenant_id", q.tenantID, "error", err)
		return false, apierror.Unavailable("the first answer to this question is unavailable; ask again with a new Idempotency-Key")
	}
	data := q.s.aiAskAuditData(question, p)
	data["replayed"] = true
	if err := q.s.appendRouteAudit(q.r, "ai.ask", q.first.AnswerID, data); err != nil {
		q.s.log.Warn("audit ai.ask failed", "error", err)
		return false, apierror.Unavailable("the AI audit trail is temporarily unavailable")
	}
	w.Header().Set("Idempotent-Replayed", "true")
	writeJSON(w, http.StatusOK, json.RawMessage(body))
	return true, nil
}

// keep stores the answer for a repeat. Without it a repeat is answered anew,
// and still counted once.
func (q *aiRepeat) keep(answerID string, body []byte) {
	if q == nil || len(body) > maxAIReplayBytes {
		return
	}
	ctx := q.r.Context()
	sealed, err := tenantcrypto.Seal(ctx, q.tenantID, body, q.seal())
	if err == nil {
		err = q.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
			return (store.AIReplays{}).Keep(ctx, sc, q.key, answerID, sealed, aiReplayWindow)
		})
	}
	if err != nil {
		q.s.log.Warn("ai: the answer could not be kept for a repeat", "tenant_id", q.tenantID, "error", err)
		return
	}
	q.kept = true
}

// done gives the key back unless its answer was kept.
func (q *aiRepeat) done() {
	if q != nil && !q.kept {
		q.giveBack()
	}
}

func (q *aiRepeat) giveBack() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(q.r.Context()), 5*time.Second)
	defer cancel()
	if err := q.inTenant(ctx, func(ctx context.Context, sc tenancy.Scope) error {
		return (store.AIReplays{}).Release(ctx, sc, q.key)
	}); err != nil {
		q.s.log.Warn("ai: the idempotency key could not be given back", "tenant_id", q.tenantID, "error", err)
	}
}
