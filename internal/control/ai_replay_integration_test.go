// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/usage"
)

// countedOnce counts AI questions the way the billing journal does: an event it
// has seen adds nothing.
type countedOnce struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (c *countedOnce) RecordEvent(_ context.Context, tenantID, eventID string, deltas []usage.Delta) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range deltas {
		if d.Meter == usage.MeterAICalls {
			c.seen[tenantID+"/"+eventID] = true
		}
	}
	return nil
}

func (c *countedOnce) questions(tenant string) (n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.seen {
		if strings.HasPrefix(k, tenant+"/") {
			n++
		}
	}
	return n
}

// A question whose answer got lost is sent again with the same key: it returns
// the first answer, counts once and is audited both times.
func TestRepeatedAIQuestionReturnsTheFirstAnswerAndCountsOnce(t *testing.T) {
	h, db := setupAPI(t)
	count := &countedOnce{seen: map[string]bool{}}
	usage.SetRecorder(count)
	t.Cleanup(func() { usage.SetRecorder(nil) })
	tenant, other := freshTenant(t, db, "ai-repeat"), freshTenant(t, db, "ai-repeat-b")
	ask := func(tenant, key, question string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"question": question})
		req := httptest.NewRequest(http.MethodPost, "/v1/ai/ask", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Probectl-Tenant", tenant)
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	const question = "why is checkout slow?"
	first := ask(tenant, "k1", question)
	if first.Code != http.StatusOK || first.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("first: %d %v %s", first.Code, first.Header(), first.Body)
	}
	again := ask(tenant, "k1", question)
	if again.Code != http.StatusOK || again.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("repeat: %d %v %s", again.Code, again.Header(), again.Body)
	}
	id := func(rec *httptest.ResponseRecorder) string {
		var a struct{ ID string }
		mustJSON(t, rec, &a)
		return a.ID
	}
	if id(first) == "" || id(first) != id(again) {
		t.Fatalf("the repeat has answer %q, the first %q", id(again), id(first))
	}
	if n := count.questions(tenant); n != 1 {
		t.Fatalf("counted %d questions, want 1", n)
	}
	if rec := ask(tenant, "k1", "why is login slow?"); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("the key with another question: %d %s, want 422", rec.Code, rec.Body)
	}
	if rec := ask(tenant, strings.Repeat("k", 201), question); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("an endless key: %d, want 422", rec.Code)
	}
	for _, tc := range []struct{ name, tenant, key string }{{"another key", tenant, "k2"}, {"no key", tenant, ""}, {"another tenant's same key", other, "k1"}} {
		if rec := ask(tc.tenant, tc.key, question); rec.Code != http.StatusOK || rec.Header().Get("Idempotent-Replayed") != "" || id(rec) == id(first) {
			t.Errorf("%s: %d, replayed %q", tc.name, rec.Code, rec.Header().Get("Idempotent-Replayed"))
		}
	}
	if got := []int{count.questions(tenant), count.questions(other)}; got[0] != 3 || got[1] != 1 {
		t.Errorf("counted %v questions, want 3 and 1", got)
	}
	var audited, replays int
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE data->>'replayed' = 'true')
			FROM audit_events WHERE action = 'ai.ask'`).Scan(&audited, &replays)
	}); err != nil || audited != 4 || replays != 1 {
		t.Errorf("audited %d answers, %d of them repeated (%v), want 4 and 1", audited, replays, err)
	}
}

// A repeat waits its turn, and someone who has lost a right since does not get
// the answer they had it for.
func TestAIQuestionKeyIsHeldAndFollowsTheAskersRights(t *testing.T) {
	_, db := setupAPI(t)
	tenant := freshTenant(t, db, "ai-key")
	s := &Server{pool: db.Pool(), log: quietLog(), cfg: &config.Config{}, routeAudit: func(*http.Request, string, string, map[string]any) error { return nil }}
	r := httptest.NewRequest(http.MethodPost, "/v1/ai/ask", nil)
	r.Header.Set("Idempotency-Key", "k")
	q := askRequest{Question: "why?"}
	full := &auth.Principal{TenantID: tenant, UserID: "u", Permissions: map[string]bool{"ai.query": true, "events.read": true}}
	less := &auth.Principal{TenantID: tenant, UserID: "u", Permissions: map[string]bool{"ai.query": true}}

	first, err := s.claimAIQuestion(r, full, q)
	if err != nil || first == nil || first.first != nil {
		t.Fatalf("first claim = %+v, %v", first, err)
	}
	if _, err := s.claimAIQuestion(r, full, q); !isKind(err, apierror.KindConflict) {
		t.Fatalf("a repeat while the first is being answered = %v, want a conflict", err)
	}
	first.done() // it failed: the key is free again
	if first, err = s.claimAIQuestion(r, full, q); err != nil || first.first != nil {
		t.Fatalf("after a failure = %+v, %v", first, err)
	}
	first.keep("a1", []byte(`{"id":"a1"}`))
	first.done()
	if again, err := s.claimAIQuestion(r, full, q); err != nil || again.first == nil || again.first.AnswerID != "a1" {
		t.Fatalf("repeat = %+v, %v", again, err)
	}
	if again, err := s.claimAIQuestion(r, less, q); err != nil || again.first != nil {
		t.Fatalf("a repeat with fewer rights = %+v, %v; want a new answer", again, err)
	}
	someoneElse := *full
	someoneElse.UserID = "v"
	if other, err := s.claimAIQuestion(r, &someoneElse, q); err != nil || other.first != nil {
		t.Fatalf("someone else's same key = %+v, %v; want its own answer", other, err)
	}
}

func isKind(err error, kind apierror.Kind) bool {
	var ae *apierror.Error
	return errors.As(err, &ae) && ae.Kind == kind
}
