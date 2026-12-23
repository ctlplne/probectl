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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
)

// INV-03/RT-02 end to end over HTTP: the /v1/api-tokens surface creates, lists
// and revokes tokens; a token past its expiry is a 401; a read-only token is
// 403 on a write route but 200 on a read route; revoking one token leaves the
// user's others working; and create/first-use/revoke are all written to the
// tenant audit chain.
func TestAPITokenLifecycleOverHTTP(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	// main_test.go installs a dev-auth hook that fires whenever AuthMode=="dev",
	// synthesizing an all-permissions principal and bypassing bearer auth. Use
	// the production "session" mode so real token authentication + scope
	// enforcement run.
	srv.cfg.AuthMode = "session"
	h := srv.Handler()
	ctx := context.Background()

	tenant, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("apitok-%d", time.Now().UnixNano()), "API token tenant")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	tenantID := tenant.ID
	// The admin manages tokens (security.keys) and can read+write tests, so a
	// read-only token minted for it can be checked against both route kinds.
	_, adminTok := directoryPrincipal(t, db, tenantID, fmt.Sprintf("apitok-admin-%d@example.com", time.Now().UnixNano()),
		permSecurityKeys, permTestRead, permTestWrite)

	do := func(method, path, bearer string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	auditCount := func(action string) int {
		t.Helper()
		var n int
		if err := db.Pool().QueryRow(ctx,
			`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenantID, action).Scan(&n); err != nil {
			t.Fatalf("count audit %s: %v", action, err)
		}
		return n
	}

	// CREATE a read-only token via the API; the secret comes back exactly once.
	rec := do(http.MethodPost, "/v1/api-tokens", adminTok, map[string]any{"name": "ro", "scopes": []string{"read"}, "expires_in_hours": 24})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/api-tokens = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Token == "" || created.ID == "" {
		t.Fatalf("create response missing id/token: %v body=%s", err, rec.Body.String())
	}
	if auditCount("apitoken.create") < 1 {
		t.Error("create must write an apitoken.create audit event")
	}
	// A scoped bearer that can manage keys must not recover its owner's full
	// RBAC by minting an unscoped or broader successor credential.
	scopedResponse := do(http.MethodPost, "/v1/api-tokens", adminTok, map[string]any{"name": "security-only", "scopes": []string{permSecurityKeys}})
	if scopedResponse.Code != http.StatusCreated {
		t.Fatalf("mint security-only token = %d: %s", scopedResponse.Code, scopedResponse.Body.String())
	}
	var securityOnly struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(scopedResponse.Body.Bytes(), &securityOnly); err != nil || securityOnly.Token == "" {
		t.Fatalf("decode security-only token: %v", err)
	}
	for _, attempt := range []struct {
		name   string
		scopes []string
	}{
		{"unscoped", nil},
		{"other-write", []string{permTestWrite}},
		{"read-alias", []string{"read"}},
		{"unknown", []string{"not.a.permission"}},
	} {
		rec := do(http.MethodPost, "/v1/api-tokens", securityOnly.Token, map[string]any{"name": attempt.name, "scopes": attempt.scopes})
		if rec.Code != http.StatusForbidden {
			t.Errorf("security-only token minted %s successor: status %d", attempt.name, rec.Code)
		}
	}
	if rec := do(http.MethodPost, "/v1/api-tokens", securityOnly.Token, map[string]any{"name": "rollover", "scopes": []string{permSecurityKeys}}); rec.Code != http.StatusCreated {
		t.Errorf("security-only token cannot roll its own scope: %d: %s", rec.Code, rec.Body.String())
	}

	// A read-only token: 200 on a read route, 403 on a write route.
	if rec := do(http.MethodGet, "/v1/tests", created.Token, nil); rec.Code != http.StatusOK {
		t.Errorf("read-only token on GET /v1/tests = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/v1/tests", created.Token, map[string]any{"name": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("read-only token on POST /v1/tests = %d, want 403 (scope strips test.write)", rec.Code)
	}
	if auditCount("apitoken.first_use") < 1 {
		t.Error("the first use of a token must write an apitoken.first_use audit event")
	}

	// A SECOND token so per-token revoke can be shown to spare the others.
	rec = do(http.MethodPost, "/v1/api-tokens", adminTok, map[string]any{"name": "keep", "expires_in_hours": 24})
	if rec.Code != http.StatusCreated {
		t.Fatalf("second create = %d; body=%s", rec.Code, rec.Body.String())
	}
	var keep struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keep)

	// LIST shows the tokens, never a secret.
	rec = do(http.MethodGet, "/v1/api-tokens", adminTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/api-tokens = %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(created.Token)) || bytes.Contains(rec.Body.Bytes(), []byte(keep.Token)) {
		t.Error("the list response must never contain a token secret")
	}

	// REVOKE the read-only token; the other token keeps working.
	if rec := do(http.MethodDelete, "/v1/api-tokens/"+created.ID, adminTok, nil); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/api-tokens/%s = %d; body=%s", created.ID, rec.Code, rec.Body.String())
	}
	if auditCount("apitoken.revoke") < 1 {
		t.Error("revoke must write an apitoken.revoke audit event")
	}
	if rec := do(http.MethodGet, "/v1/tests", created.Token, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("a revoked token = %d, want 401", rec.Code)
	}
	if rec := do(http.MethodGet, "/v1/tests", keep.Token, nil); rec.Code != http.StatusOK {
		t.Errorf("the user's OTHER token must still work after a per-token revoke: %d", rec.Code)
	}

	// EXPIRY: a token past expires_at is a 401 (minted directly with a past expiry).
	expiredSecret := "expired-http-" + tenantID
	adminUserID := keepOwner(ctx, t, db, tenantID)
	if _, err := store.NewMCPTokens(db.Pool()).CreateWithLifetime(ctx, tenantID, adminUserID, "expired", crypto.Hash([]byte(expiredSecret)), time.Now().Add(-time.Minute), nil); err != nil {
		t.Fatalf("mint expired token: %v", err)
	}
	if rec := do(http.MethodGet, "/v1/tests", expiredSecret, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("an expired token = %d, want 401", rec.Code)
	}
}

// A stalled audit append must prevent a credential mutation from committing.
// The lock is held by a separate transaction until the request deadline, so
// this exercises the real PostgreSQL transaction boundary without changing
// production audit code or modifying any other tenant's audit stream.
func TestAPITokenMutationRollsBackWhenAuditFails(t *testing.T) {
	srv, db := setupAPIServerWithLatest(t, nil)
	srv.cfg.AuthMode = "session"
	h := srv.Handler()
	ctx := context.Background()
	tenant, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("apitok-audit-%d", time.Now().UnixNano()), "API token audit tenant")
	if err != nil {
		t.Fatal(err)
	}
	userID, adminToken := directoryPrincipal(t, db, tenant.ID, fmt.Sprintf("apitok-audit-%d@example.com", time.Now().UnixNano()), permSecurityKeys)

	request := func(requestCtx context.Context, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data)).WithContext(requestCtx)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// Complete the admin bearer's first-use audit before blocking the stream.
	if rec := request(ctx, http.MethodGet, "/v1/api-tokens", nil); rec.Code != http.StatusOK {
		t.Fatalf("prime token = %d: %s", rec.Code, rec.Body.String())
	}
	repo := store.NewMCPTokens(db.Pool())
	secret := "audit-rollback-existing-" + tenant.ID
	existingID, err := repo.CreateWithLifetime(ctx, tenant.ID, userID, "existing", crypto.Hash([]byte(secret)), time.Now().Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	otherTenant, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("apitok-other-%d", time.Now().UnixNano()), "Other API token tenant")
	if err != nil {
		t.Fatal(err)
	}
	otherUserID, _ := directoryPrincipal(t, db, otherTenant.ID, fmt.Sprintf("apitok-other-%d@example.com", time.Now().UnixNano()), permSecurityKeys)
	otherSecret := "other-tenant-token-" + otherTenant.ID
	otherID, err := repo.CreateWithLifetime(ctx, otherTenant.ID, otherUserID, "other", crypto.Hash([]byte(otherSecret)), time.Now().Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := request(ctx, http.MethodDelete, "/v1/api-tokens/"+otherID, nil); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant revoke = %d, want 404", rec.Code)
	}
	if _, err := repo.AuthenticateFull(ctx, crypto.Hash([]byte(otherSecret))); err != nil {
		t.Errorf("cross-tenant revoke changed other token: %v", err)
	}

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"create", http.MethodPost, "/v1/api-tokens", map[string]any{"name": "must-rollback"}},
		{"revoke", http.MethodDelete, "/v1/api-tokens/" + existingID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lockTx, err := db.Pool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lockTx.Rollback(ctx) }()
			if _, err := lockTx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit:'||$1::text, 0))`, tenant.ID); err != nil {
				t.Fatal(err)
			}
			var lockPID int
			if err := lockTx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&lockPID); err != nil {
				t.Fatal(err)
			}
			requestCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- request(requestCtx, tc.method, tc.path, tc.body) }()
			waitCtx, stopWaiting := context.WithTimeout(ctx, 10*time.Second)
			defer stopWaiting()
			blocked := false
			for !blocked && waitCtx.Err() == nil {
				if err := db.Pool().QueryRow(waitCtx,
					`SELECT EXISTS (
						 SELECT 1 FROM pg_locks waiter JOIN pg_locks holder
						   ON holder.locktype = waiter.locktype AND holder.database = waiter.database
						  AND holder.classid = waiter.classid AND holder.objid = waiter.objid
						  AND holder.objsubid = waiter.objsubid
						 WHERE holder.pid = $1 AND holder.granted AND NOT waiter.granted
						   AND waiter.locktype = 'advisory')`, lockPID,
				).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if !blocked {
					time.Sleep(20 * time.Millisecond)
				}
			}
			if !blocked {
				t.Fatal("request never reached the held tenant audit lock")
			}
			cancel()
			var rec *httptest.ResponseRecorder
			select {
			case rec = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("request did not finish after audit cancellation")
			}
			// The caller left while its audit record waited, so nobody reads this answer.
			if rec.Code != statusClientClosedRequest {
				t.Errorf("%s returned %d after audit failure, want %d; body=%s", tc.name, rec.Code, statusClientClosedRequest, rec.Body.String())
			}
			if err := lockTx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if tc.name == "create" {
				var n int
				if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM mcp_tokens WHERE tenant_id = $1 AND name = $2`, tenant.ID, "must-rollback").Scan(&n); err != nil || n != 0 {
					t.Errorf("create survived failed audit: count=%d err=%v", n, err)
				}
			} else if _, err := repo.AuthenticateFull(ctx, crypto.Hash([]byte(secret))); err != nil {
				t.Errorf("revoke survived failed audit: %v", err)
			}
		})
	}
}

// keepOwner returns a user id in the tenant (any active user) to own the
// directly-minted expired token's FK.
func keepOwner(ctx context.Context, t *testing.T, db *store.DB, tenantID string) string {
	t.Helper()
	var id string
	if err := db.Pool().QueryRow(ctx,
		`SELECT id::text FROM users WHERE tenant_id = $1 ORDER BY created_at LIMIT 1`, tenantID).Scan(&id); err != nil {
		t.Fatalf("find a tenant user: %v", err)
	}
	return id
}
