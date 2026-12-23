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
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// --- helpers ---

func scimToken(t *testing.T, db *store.DB, tenantID, name string) string {
	t.Helper()
	tok, err := auth.RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.NewScimTokens(db.Pool()).Create(context.Background(), tenantID, name, crypto.Hash([]byte(tok))); err != nil {
		t.Fatalf("mint scim token: %v", err)
	}
	return tok
}

func scimReq(t *testing.T, h http.Handler, method, path, bearer, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *bytes.Reader
	if body != "" {
		r = bytes.NewReader([]byte(body))
	} else {
		r = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, r)
	req.Header.Set("Content-Type", "application/scim+json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func scimUserBody(userName, ext, dept string) string {
	return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + userName +
		`","externalId":"` + ext + `","name":{"formatted":"Test User"},"emails":[{"value":"` + userName +
		`","primary":true}],"active":true,"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"` + dept + `"}}`
}

func scimID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var m map[string]any
	mustJSON(t, rec, &m)
	id, _ := m["id"].(string)
	if id == "" {
		t.Fatalf("no id in SCIM response: %s", rec.Body)
	}
	return id
}

type scimListDoc struct {
	TotalResults int              `json:"totalResults"`
	StartIndex   int              `json:"startIndex"`
	ItemsPerPage int              `json:"itemsPerPage"`
	Resources    []map[string]any `json:"Resources"`
}

func scimList(t *testing.T, rec *httptest.ResponseRecorder) scimListDoc {
	t.Helper()
	var out scimListDoc
	mustJSON(t, rec, &out)
	return out
}

func sessionReq(t *testing.T, h http.Handler, method, path string, cookie *http.Cookie, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *bytes.Reader
	if body != "" {
		r = bytes.NewReader([]byte(body))
	} else {
		r = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// --- SCIM Users lifecycle + conformance ---

func TestSCIMUserLifecycleAndConformance(t *testing.T) {
	h, db := setupAPI(t)
	tenant := freshTenant(t, db, "scim")
	token := scimToken(t, db, tenant, "okta")

	rec := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("ada@x.com", "ext-1", "netops"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/scim+json") {
		t.Errorf("content-type = %q, want application/scim+json", ct)
	}
	id := scimID(t, rec)
	var created map[string]any
	mustJSON(t, rec, &created)
	if created["active"] != true || created["externalId"] != "ext-1" {
		t.Errorf("created user = %+v", created)
	}

	// duplicate userName → 409 uniqueness
	if dup := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("ada@x.com", "ext-2", "netops")); dup.Code != http.StatusConflict {
		t.Errorf("duplicate userName: %d %s, want 409", dup.Code, dup.Body)
	}

	// list filter (URL-encoded `userName eq "ada@x.com"`)
	q := url.Values{"filter": {`userName eq "ada@x.com"`}}.Encode()
	list := scimReq(t, h, http.MethodGet, "/scim/v2/Users?"+q, token, "")
	var lr map[string]any
	mustJSON(t, list, &lr)
	if list.Code != http.StatusOK || lr["totalResults"].(float64) != 1 {
		t.Errorf("list filter: %d %+v", list.Code, lr)
	}

	// get
	if g := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, token, ""); g.Code != http.StatusOK {
		t.Errorf("get: %d %s", g.Code, g.Body)
	}

	// deactivate via PATCH (Okta valueless form)
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`
	pr := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, token, patch)
	var patched map[string]any
	mustJSON(t, pr, &patched)
	if pr.Code != http.StatusOK || patched["active"] != false {
		t.Errorf("patch deactivate: %d active=%v", pr.Code, patched["active"])
	}

	// delete → 204, then gone (404)
	if d := scimReq(t, h, http.MethodDelete, "/scim/v2/Users/"+id, token, ""); d.Code != http.StatusNoContent {
		t.Errorf("delete: %d", d.Code)
	}
	if g := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, token, ""); g.Code != http.StatusNotFound {
		t.Errorf("get after delete: %d, want 404", g.Code)
	}
}

// --- bearer auth + tenant isolation ---

func TestSCIMAuthAndTenantIsolation(t *testing.T) {
	h, db := setupAPI(t)
	tA := freshTenant(t, db, "scimA")
	tokA := scimToken(t, db, tA, "a")
	tB := freshTenant(t, db, "scimB")
	tokB := scimToken(t, db, tB, "b")

	if rec := scimReq(t, h, http.MethodGet, "/scim/v2/Users", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no bearer: %d, want 401", rec.Code)
	}
	if rec := scimReq(t, h, http.MethodGet, "/scim/v2/Users", "bogus-token", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("invalid bearer: %d, want 401", rec.Code)
	}

	// create a user in A
	id := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", tokA, scimUserBody("only-a@x.com", "a-1", "x")))
	// B's token cannot see A's user (RLS) → 404
	if rec := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, tokB, ""); rec.Code != http.StatusNotFound {
		t.Errorf("cross-tenant get: %d, want 404", rec.Code)
	}
	listB := scimReq(t, h, http.MethodGet, "/scim/v2/Users?count=10", tokB, "")
	if listB.Code != http.StatusOK {
		t.Fatalf("tenant B list: %d %s", listB.Code, listB.Body)
	}
	if lr := scimList(t, listB); lr.TotalResults != 0 || len(lr.Resources) != 0 {
		t.Fatalf("tenant B list saw tenant A users: %+v", lr)
	}

	// Writing to tenant A's user with B's token, or to an id that never
	// existed, is a SCIM 404 (RFC 7644 §3.12) — not a 400 "invalid attributes"
	// an IdP would treat as a permanent schema error — and changes nothing.
	deactivate := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	for _, c := range []struct{ token, id string }{{tokB, id}, {tokA, "00000000-0000-4000-8000-00000000dead"}} {
		if rec := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+c.id, c.token, deactivate); rec.Code != http.StatusNotFound ||
			!strings.Contains(rec.Body.String(), `"status":"404"`) {
			t.Errorf("PATCH unknown user %s = %d %s, want a SCIM 404", c.id, rec.Code, rec.Body)
		}
		if rec := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+c.id, c.token, scimUserBody("only-a@x.com", "a-1", "y")); rec.Code != http.StatusNotFound {
			t.Errorf("PUT unknown user %s = %d %s, want 404", c.id, rec.Code, rec.Body)
		}
	}
	if rec := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, tokA, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active":true`) {
		t.Fatalf("tenant A's user after B's write attempts = %d %s, want unchanged and active", rec.Code, rec.Body)
	}
}

func TestSCIMDirectoryCapsAndSQLPagination(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	srv.withSCIMControls(2, 2, 0)
	h := srv.Handler()
	tenant := freshTenant(t, db, "scimcap")
	token := scimToken(t, db, tenant, "okta")

	first := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("cap1@x.com", "cap-1", "eng"))
	if first.Code != http.StatusCreated {
		t.Fatalf("create first user: %d %s", first.Code, first.Body)
	}
	second := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("cap2@x.com", "cap-2", "eng"))
	if second.Code != http.StatusCreated {
		t.Fatalf("create second user: %d %s", second.Code, second.Body)
	}
	overUser := scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("cap3@x.com", "cap-3", "eng"))
	if overUser.Code != http.StatusConflict || !strings.Contains(overUser.Body.String(), `"scimType":"tooMany"`) {
		t.Fatalf("over user cap = %d %s, want 409 tooMany", overUser.Code, overUser.Body)
	}

	allUsers := scimList(t, scimReq(t, h, http.MethodGet, "/scim/v2/Users?startIndex=1&count=2", token, ""))
	if allUsers.TotalResults != 2 || allUsers.ItemsPerPage != 2 || len(allUsers.Resources) != 2 {
		t.Fatalf("all users page = %+v, want total/items/resources 2", allUsers)
	}
	secondUser := scimList(t, scimReq(t, h, http.MethodGet, "/scim/v2/Users?startIndex=2&count=1", token, ""))
	if secondUser.TotalResults != 2 || secondUser.StartIndex != 2 || secondUser.ItemsPerPage != 1 || len(secondUser.Resources) != 1 {
		t.Fatalf("second users page = %+v, want SQL-bounded page 2/1", secondUser)
	}
	if secondUser.Resources[0]["id"] != allUsers.Resources[1]["id"] {
		t.Fatalf("users startIndex=2 returned id %v, want second full-page id %v", secondUser.Resources[0]["id"], allUsers.Resources[1]["id"])
	}

	g1 := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, `{"displayName":"Engineers A"}`)
	if g1.Code != http.StatusCreated {
		t.Fatalf("create first group: %d %s", g1.Code, g1.Body)
	}
	g2 := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, `{"displayName":"Engineers B"}`)
	if g2.Code != http.StatusCreated {
		t.Fatalf("create second group: %d %s", g2.Code, g2.Body)
	}
	overGroup := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, `{"displayName":"Engineers C"}`)
	if overGroup.Code != http.StatusConflict || !strings.Contains(overGroup.Body.String(), `"scimType":"tooMany"`) {
		t.Fatalf("over group cap = %d %s, want 409 tooMany", overGroup.Code, overGroup.Body)
	}
	allGroups := scimList(t, scimReq(t, h, http.MethodGet, "/scim/v2/Groups?startIndex=1&count=2", token, ""))
	if allGroups.TotalResults != 2 || allGroups.ItemsPerPage != 2 || len(allGroups.Resources) != 2 {
		t.Fatalf("all groups page = %+v, want total/items/resources 2", allGroups)
	}
	secondGroup := scimList(t, scimReq(t, h, http.MethodGet, "/scim/v2/Groups?startIndex=2&count=1", token, ""))
	if secondGroup.TotalResults != 2 || secondGroup.StartIndex != 2 || secondGroup.ItemsPerPage != 1 || len(secondGroup.Resources) != 1 {
		t.Fatalf("second groups page = %+v, want SQL-bounded page 2/1", secondGroup)
	}
	if secondGroup.Resources[0]["id"] != allGroups.Resources[1]["id"] {
		t.Fatalf("groups startIndex=2 returned id %v, want second full-page id %v", secondGroup.Resources[0]["id"], allGroups.Resources[1]["id"])
	}
}

func TestSCIMTokenScopedRateLimit(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	srv.withSCIMControls(100, 100, 1)
	h := srv.Handler()
	tA := freshTenant(t, db, "scimrateA")
	tokA := scimToken(t, db, tA, "a")
	tB := freshTenant(t, db, "scimrateB")
	tokB := scimToken(t, db, tB, "b")

	if invalid := scimReq(t, h, http.MethodGet, "/scim/v2/Users", "bogus-token", ""); invalid.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token = %d %s, want 401", invalid.Code, invalid.Body)
	}
	if first := scimReq(t, h, http.MethodGet, "/scim/v2/Users", tokA, ""); first.Code != http.StatusOK {
		t.Fatalf("first token A request = %d %s, want 200", first.Code, first.Body)
	}
	second := scimReq(t, h, http.MethodGet, "/scim/v2/Users", tokA, "")
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") == "" {
		t.Fatalf("second token A request = %d retry=%q body=%s, want 429 + Retry-After", second.Code, second.Header().Get("Retry-After"), second.Body)
	}
	if other := scimReq(t, h, http.MethodGet, "/scim/v2/Users", tokB, ""); other.Code != http.StatusOK {
		t.Fatalf("token B must not share token A's bucket: %d %s", other.Code, other.Body)
	}
}

func TestSCIMTokenAdminLifecycleAndTenantIsolation(t *testing.T) {
	h, db := setupAPI(t)
	tA := freshTenant(t, db, "scimtokA")
	tB := freshTenant(t, db, "scimtokB")

	create := apiReq(t, h, http.MethodPost, "/v1/directory/scim-tokens", tA, map[string]any{"name": "okta"})
	if create.Code != http.StatusCreated {
		t.Fatalf("create token: %d %s", create.Code, create.Body)
	}
	var created struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Token string `json:"token"`
	}
	mustJSON(t, create, &created)
	if created.ID == "" || created.Name != "okta" || len(created.Token) != 64 {
		t.Fatalf("created token response = %+v, want id/name/one-time 32-byte hex token", created)
	}
	if tenant, _, err := store.NewScimTokens(db.Pool()).Authenticate(context.Background(), crypto.Hash([]byte(created.Token))); err != nil || tenant != tA {
		t.Fatalf("created token should authenticate to tenant A: tenant=%q err=%v", tenant, err)
	}

	listA := apiReq(t, h, http.MethodGet, "/v1/directory/scim-tokens", tA, nil)
	if listA.Code != http.StatusOK {
		t.Fatalf("list A: %d %s", listA.Code, listA.Body)
	}
	if !strings.Contains(listA.Body.String(), `"name":"okta"`) {
		t.Fatalf("tenant A list missing token metadata: %s", listA.Body)
	}
	if strings.Contains(listA.Body.String(), created.Token) {
		t.Fatalf("metadata list leaked the plaintext SCIM token: %s", listA.Body)
	}

	listB := apiReq(t, h, http.MethodGet, "/v1/directory/scim-tokens", tB, nil)
	if listB.Code != http.StatusOK {
		t.Fatalf("list B: %d %s", listB.Code, listB.Body)
	}
	if strings.Contains(listB.Body.String(), created.ID) || strings.Contains(listB.Body.String(), "okta") {
		t.Fatalf("tenant B saw tenant A's SCIM token metadata: %s", listB.Body)
	}

	crossDelete := apiReq(t, h, http.MethodDelete, "/v1/directory/scim-tokens/"+created.ID, tB, nil)
	if crossDelete.Code != http.StatusNotFound {
		t.Fatalf("tenant B delete of tenant A token: %d %s, want 404", crossDelete.Code, crossDelete.Body)
	}

	del := apiReq(t, h, http.MethodDelete, "/v1/directory/scim-tokens/"+created.ID, tA, nil)
	if del.Code != http.StatusNoContent {
		t.Fatalf("delete token: %d %s", del.Code, del.Body)
	}
	if _, _, err := store.NewScimTokens(db.Pool()).Authenticate(context.Background(), crypto.Hash([]byte(created.Token))); err != store.ErrInvalidScimToken {
		t.Fatalf("revoked token should no longer authenticate, err=%v", err)
	}
	after := apiReq(t, h, http.MethodGet, "/v1/directory/scim-tokens", tA, nil)
	if !strings.Contains(after.Body.String(), `"revoked_at"`) {
		t.Fatalf("revoked token should remain visible as metadata with revoked_at: %s", after.Body)
	}
}

func TestSCIMTokenCreateStoresExpiryWithinTenant(t *testing.T) {
	h, db := setupAPI(t)
	a := freshTenant(t, db, "scimexpiryA")
	b := freshTenant(t, db, "scimexpiryB")
	expires := time.Now().UTC().Add(90 * time.Minute).Truncate(time.Second)
	for _, raw := range []string{"invalid", time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)} {
		if rec := apiReq(t, h, http.MethodPost, "/v1/directory/scim-tokens", a,
			map[string]any{"name": "expiring", "expires_at": raw}); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid expiry %q status=%d, want 422: %s", raw, rec.Code, rec.Body)
		}
	}
	rec := apiReq(t, h, http.MethodPost, "/v1/directory/scim-tokens", a,
		map[string]any{"name": "expiring", "expires_at": expires.Format(time.RFC3339)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create expiring token status=%d: %s", rec.Code, rec.Body)
	}
	var created struct {
		ID        string     `json:"id"`
		Token     string     `json:"token"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	mustJSON(t, rec, &created)
	if created.ExpiresAt == nil || !created.ExpiresAt.Equal(expires) {
		t.Fatalf("create receipt expiry=%v, want %s", created.ExpiresAt, expires)
	}
	listA := apiReq(t, h, http.MethodGet, "/v1/directory/scim-tokens", a, nil)
	listB := apiReq(t, h, http.MethodGet, "/v1/directory/scim-tokens", b, nil)
	if !strings.Contains(listA.Body.String(), created.ID) || !strings.Contains(listA.Body.String(), `"expires_at"`) {
		t.Fatalf("tenant A list omitted expiry metadata: %s", listA.Body)
	}
	if strings.Contains(listB.Body.String(), created.ID) {
		t.Fatalf("tenant B list exposed A's expiring token: %s", listB.Body)
	}
	hash := crypto.Hash([]byte(created.Token))
	if tenant, _, err := store.NewScimTokens(db.Pool()).Authenticate(context.Background(), hash); err != nil || tenant != a {
		t.Fatalf("unexpired token tenant=%q err=%v", tenant, err)
	}
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(a))
	if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE scim_tokens SET expires_at = now() - interval '1 second' WHERE id = $1`, created.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.NewScimTokens(db.Pool()).Authenticate(context.Background(), hash); err != store.ErrInvalidScimToken {
		t.Fatalf("expired minted token authentication err=%v, want invalid token", err)
	}
}

func TestSCIMMetadataPatchPreservesLocalSuspensionAcrossTenants(t *testing.T) {
	h, db := setupAPI(t)
	a := freshTenant(t, db, "scimholdA")
	b := freshTenant(t, db, "scimholdB")
	aBearer := scimToken(t, db, a, "idp-a")
	bBearer := scimToken(t, db, b, "idp-b")
	aID := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", aBearer,
		scimUserBody("held@example.test", "held-a", "held")))
	bID := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", bBearer,
		scimUserBody("active@example.test", "active-b", "active")))
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(a)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE users SET status = 'suspended' WHERE id = $1`, aID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Still held"}]}`
	if rec := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+aID, aBearer, patch); rec.Code != http.StatusOK {
		t.Fatalf("metadata patch status=%d: %s", rec.Code, rec.Body)
	}
	for _, tc := range []struct{ tenant, id, want string }{{a, aID, "suspended"}, {b, bID, "active"}} {
		ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tc.tenant))
		var got string
		if err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT status FROM users WHERE id = $1`, tc.id).Scan(&got)
		}); err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Fatalf("tenant %s user status=%q, want %q", tc.tenant, got, tc.want)
		}
	}
	var updates, deprovisions int
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(a)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action = 'directory.update'),
			count(*) FILTER (WHERE action = 'directory.deprovision')
			FROM audit_events WHERE target = $1`, aID).Scan(&updates, &deprovisions)
	}); err != nil {
		t.Fatal(err)
	}
	if updates != 1 || deprovisions != 0 {
		t.Fatalf("metadata patch audit update=%d deprovision=%d, want 1/0", updates, deprovisions)
	}
	deactivate := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`
	if rec := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+aID, aBearer, deactivate); rec.Code != http.StatusOK {
		t.Fatalf("explicit deprovision status=%d: %s", rec.Code, rec.Body)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(a)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var status string
		if err := sc.Q.QueryRow(ctx, `SELECT status FROM users WHERE id = $1`, aID).Scan(&status); err != nil {
			return err
		}
		if status != "disabled" {
			return fmt.Errorf("explicit active=false status=%q, want disabled", status)
		}
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE target = $1 AND action = 'directory.deprovision'`, aID).Scan(&deprovisions)
	}); err != nil {
		t.Fatal(err)
	}
	if deprovisions != 1 {
		t.Fatalf("explicit deprovision audit rows=%d, want 1", deprovisions)
	}
}

// --- deprovision → IMMEDIATE session revocation (the S31 Done-when) ---

func TestSCIMDeprovisionRevokesSession(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant := freshTenant(t, db, "scimdep")
	token := scimToken(t, db, tenant, "okta")

	id := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("bob@x.com", "dep-1", "x")))

	// mint a live session for the user
	sessTok, err := srv.sessions.Issue(context.Background(), auth.Session{
		TenantID: tenant, UserID: id, Email: "bob@x.com", DisplayName: "Bob", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookie, Value: sessTok}

	if rec := withCookie(t, h, http.MethodGet, "/v1/me", cookie); rec.Code != http.StatusOK {
		t.Fatalf("session should resolve before deprovision: %d %s", rec.Code, rec.Body)
	} else if rotated := findCookie(rec.Result().Cookies(), auth.SessionCookie); rotated != nil && rotated.Value != "" {
		// The first authorization can rotate a session whose permission
		// fingerprint was not present at issuance. Follow the live token so
		// the post-deprovision 401 proves revocation, not stale-cookie reuse.
		cookie = rotated
	}

	// deprovision via SCIM (active=false)
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	if pr := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, token, patch); pr.Code != http.StatusOK {
		t.Fatalf("deprovision: %d %s", pr.Code, pr.Body)
	}

	// the session is revoked at once → 401
	if rec := withCookie(t, h, http.MethodGet, "/v1/me", cookie); rec.Code != http.StatusUnauthorized {
		t.Errorf("session must be revoked immediately on deprovision: %d", rec.Code)
	}
}

func TestSCIMReactivationClearsSurvivingCredentialBeforeEnablingUser(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant := freshTenant(t, db, "scimreactivate")
	scimBearer := scimToken(t, db, tenant, "okta")
	id := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", scimBearer,
		scimUserBody("reactivate@x.com", "reactivate-1", "x")))
	patch := func(active bool) *httptest.ResponseRecorder {
		value := "false"
		if active {
			value = "true"
		}
		body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":` + value + `}]}`
		return scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, scimBearer, body)
	}
	if rec := patch(false); rec.Code != http.StatusOK {
		t.Fatalf("deactivate: %d %s", rec.Code, rec.Body)
	}
	// Simulate a credential that cleanup failed to remove. The inactive user
	// cannot use it, and reactivation must revoke it before status becomes active.
	staleToken, err := auth.RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	staleHash := crypto.Hash([]byte(staleToken))
	if _, err := store.NewMCPTokens(db.Pool()).Create(context.Background(), tenant, id, "stale-after-failed-cleanup", staleHash); err != nil {
		t.Fatal(err)
	}
	sibling := freshTenant(t, db, "scimreactivate-sibling")
	siblingBearer := scimToken(t, db, sibling, "okta")
	siblingID := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", siblingBearer,
		scimUserBody("sibling-reactivate@x.com", "sibling-reactivate-1", "x")))
	siblingToken, err := auth.RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	siblingHash := crypto.Hash([]byte(siblingToken))
	if _, err := store.NewMCPTokens(db.Pool()).Create(context.Background(), sibling, siblingID, "sibling-untouched", siblingHash); err != nil {
		t.Fatal(err)
	}
	if rec := patch(true); rec.Code != http.StatusOK {
		t.Fatalf("reactivate: %d %s", rec.Code, rec.Body)
	}
	if _, err := store.NewMCPTokens(db.Pool()).AuthenticateFull(context.Background(), staleHash); !errors.Is(err, store.ErrInvalidToken) {
		t.Fatalf("reactivation restored a surviving credential: %v", err)
	}
	if result, err := store.NewMCPTokens(db.Pool()).AuthenticateFull(context.Background(), siblingHash); err != nil || result.TenantID != sibling {
		t.Fatalf("tenant A reactivation changed tenant B's credential: result=%+v err=%v", result, err)
	}
}

func TestSCIMInvalidUserPatchLeavesUserSessionAndAuditUnchanged(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant := freshTenant(t, db, "sciminvalid")
	token := scimToken(t, db, tenant, "okta")

	id := scimID(t, scimReq(
		t,
		h,
		http.MethodPost,
		"/scim/v2/Users",
		token,
		scimUserBody("invalid-patch@x.com", "invalid-patch-1", "x"),
	))
	sessTok, err := srv.sessions.Issue(context.Background(), auth.Session{
		TenantID:    tenant,
		UserID:      id,
		Email:       "invalid-patch@x.com",
		DisplayName: "Invalid Patch",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookie, Value: sessTok}

	invalidPatches := []string{
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Must Not Persist"},{"op":"replace","path":"active","value":"maybe"}]}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":"maybe"}}]}`,
	}
	for i, patch := range invalidPatches {
		rec := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, token, patch)
		if rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), `"scimType":"invalidValue"`) {
			t.Fatalf("invalid PATCH %d = %d %s, want 400 invalidValue", i, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "maybe") {
			t.Fatalf("invalid PATCH %d echoed the rejected value: %s", i, rec.Body)
		}

		got := scimReq(t, h, http.MethodGet, "/scim/v2/Users/"+id, token, "")
		var user map[string]any
		mustJSON(t, got, &user)
		if got.Code != http.StatusOK || user["active"] != true || user["displayName"] != "Test User" {
			t.Fatalf("invalid PATCH %d changed user: %d %+v", i, got.Code, user)
		}
		if session := withCookie(t, h, http.MethodGet, "/v1/me", cookie); session.Code != http.StatusOK {
			t.Fatalf("invalid PATCH %d revoked session: %d %s", i, session.Code, session.Body)
		} else if rotated := findCookie(session.Result().Cookies(), auth.SessionCookie); rotated != nil && rotated.Value != "" {
			cookie = rotated
		}
	}

	if got := countTenantRows(
		t,
		db,
		tenant,
		`SELECT count(*) FROM audit_events
		  WHERE target = $1 AND action IN ('directory.update', 'directory.deprovision')`,
		id,
	); got != 0 {
		t.Fatalf("invalid PATCH appended %d successful update/deprovision audit rows", got)
	}

	// Preserve Entra's string-boolean form, including immediate revocation.
	entra := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":"False"}]}`
	if rec := scimReq(t, h, http.MethodPatch, "/scim/v2/Users/"+id, token, entra); rec.Code != http.StatusOK {
		t.Fatalf("valid Entra deprovision = %d %s", rec.Code, rec.Body)
	}
	if session := withCookie(t, h, http.MethodGet, "/v1/me", cookie); session.Code != http.StatusUnauthorized {
		t.Fatalf("valid Entra deprovision left session active: %d %s", session.Code, session.Body)
	}
}

// --- SCIM Groups → role + membership (group-sync mapping) ---

func TestSCIMGroupsMembership(t *testing.T) {
	h, db := setupAPI(t)
	tenant := freshTenant(t, db, "scimgrp")
	token := scimToken(t, db, tenant, "okta")

	uid := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("eng@x.com", "g-1", "eng")))

	gBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Engineers","members":[{"value":"` + uid + `"}]}`
	grec := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, gBody)
	if grec.Code != http.StatusCreated {
		t.Fatalf("create group: %d %s", grec.Code, grec.Body)
	}
	gid := scimID(t, grec)

	if g := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/"+gid, token, ""); !strings.Contains(g.Body.String(), uid) {
		t.Errorf("group should list the member: %s", g.Body)
	}

	// remove the member (filter form)
	rm := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"` + uid + `\"]"}]}`
	if pr := scimReq(t, h, http.MethodPatch, "/scim/v2/Groups/"+gid, token, rm); pr.Code != http.StatusOK {
		t.Fatalf("patch remove member: %d %s", pr.Code, pr.Body)
	}
	if g := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/"+gid, token, ""); strings.Contains(g.Body.String(), uid) {
		t.Errorf("member should be removed: %s", g.Body)
	}
}

func TestSCIMIRInvestigatorRoleIsExactAndTenantIsolated(t *testing.T) {
	h, db := setupAPI(t)
	tenantA := freshTenant(t, db, "scim-ir-a")
	tenantB := freshTenant(t, db, "scim-ir-b")
	tokenA := scimToken(t, db, tenantA, "idp-a")
	tokenB := scimToken(t, db, tenantB, "idp-b")
	create := func(token, displayName string) string {
		t.Helper()
		response := scimReq(
			t,
			h,
			http.MethodPost,
			"/scim/v2/Groups",
			token,
			`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"`+
				displayName+
				`"}`,
		)
		if response.Code != http.StatusCreated {
			t.Fatalf("create %q group: %d %s",
				displayName, response.Code, response.Body)
		}
		return scimID(t, response)
	}
	roleA := create(tokenA, "IR Investigator")
	roleB := create(tokenB, "IR Investigator")
	ordinary := create(tokenA, "IR Investigators")

	permissions := func(tenantID, roleID string) []string {
		t.Helper()
		var out []string
		err := tenancy.InTenant(
			tenancy.WithTenant(
				context.Background(),
				tenancy.ID(tenantID),
			),
			db.Pool(),
			func(ctx context.Context, scope tenancy.Scope) error {
				var err error
				out, err = (store.Roles{}).Permissions(
					ctx,
					scope,
					roleID,
				)
				return err
			},
		)
		if err != nil {
			t.Fatalf("permissions tenant=%s role=%s: %v",
				tenantID, roleID, err)
		}
		return out
	}
	for tenantID, roleID := range map[string]string{
		tenantA: roleA,
		tenantB: roleB,
	} {
		got := permissions(tenantID, roleID)
		if len(got) != 1 || got[0] != permIRInvestigate {
			t.Fatalf("tenant %s IR permissions = %v", tenantID, got)
		}
	}
	if got := permissions(tenantA, ordinary); len(got) != 0 {
		t.Fatalf("lookalike group received IR permission: %v", got)
	}
	if got := permissions(tenantB, roleA); len(got) != 0 {
		t.Fatalf("tenant B read tenant A IR role permissions: %v", got)
	}
}

// --- ABAC enforced over RBAC ---

// createUserWithPerm provisions a user (with attributes) and grants it a single
// permission via a fresh role bound at tenant scope.
func createUserWithPerm(t *testing.T, db *store.DB, tenant, email string, attrs map[string]string, perm string) string {
	t.Helper()
	var uid string
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenant))
	err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		u, e := store.Users{}.CreateSCIM(ctx, sc, store.User{Email: email, UserName: email, Attributes: attrs})
		if e != nil {
			return e
		}
		uid = u.ID
		role, e := store.Roles{}.Create(ctx, sc, "svc-"+email[:3], "svc", "")
		if e != nil {
			return e
		}
		if e := (store.Roles{}).AddPermission(ctx, sc, role.ID, perm); e != nil {
			return e
		}
		return store.RoleBindings{}.Bind(ctx, sc, "user", uid, role.ID)
	})
	if err != nil {
		t.Fatalf("create user with perm: %v", err)
	}
	return uid
}

func createDenyPolicy(t *testing.T, db *store.DB, tenant, perm string, subj map[string]string) {
	t.Helper()
	ctx := tenancy.WithTenant(context.Background(), tenancy.ID(tenant))
	err := tenancy.InTenant(ctx, db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, e := store.ABACPolicies{}.Create(ctx, sc, auth.Policy{
			Name: "deny-" + perm, Effect: auth.PolicyDeny, Permission: perm, Subject: subj, Priority: 10, Enabled: true,
		})
		return e
	})
	if err != nil {
		t.Fatalf("create deny policy: %v", err)
	}
}

func TestABACEnforcedOverRBAC(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	testBody := `{"name":"t","type":"icmp","target":"1.1.1.1"}`

	// Tenant 1: a contractor with test.write (RBAC) but a DENY policy → 403.
	t1 := freshTenant(t, db, "abac1")
	u1 := createUserWithPerm(t, db, t1, "con@x.com", map[string]string{"department": "contractor"}, "test.write")
	createDenyPolicy(t, db, t1, "test.write", map[string]string{"department": "contractor"})
	sess1, err := srv.sessions.Issue(context.Background(), auth.Session{TenantID: t1, UserID: u1, Email: "con@x.com", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	rec := sessionReq(t, h, http.MethodPost, "/v1/tests", &http.Cookie{Name: auth.SessionCookie, Value: sess1}, testBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ABAC should deny the RBAC-permitted write: %d %s", rec.Code, rec.Body)
	}

	// Tenant 2: same RBAC grant, no policy → allowed (201).
	t2 := freshTenant(t, db, "abac2")
	u2 := createUserWithPerm(t, db, t2, "stf@x.com", map[string]string{"department": "netops"}, "test.write")
	sess2, err := srv.sessions.Issue(context.Background(), auth.Session{TenantID: t2, UserID: u2, Email: "stf@x.com", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	rec = sessionReq(t, h, http.MethodPost, "/v1/tests", &http.Cookie{Name: auth.SessionCookie, Value: sess2}, testBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("RBAC-permitted write with no policy should succeed: %d %s", rec.Code, rec.Body)
	}
}

// --- SCIM Group PATCH: rename applies, and a failed sync is atomic + honest ---

// Regression for two silent-failure bugs in scimPatchGroup: (1) a PATCH that
// replaced displayName parsed the rename and then dropped it on the floor
// (the handler never applied gp.DisplayName); (2) every Bind/Unbind error was
// discarded (`_ =`), so a half-failed membership sync answered 200 OK and the
// IdP believed state that didn't exist.
func TestSCIMGroupRenameAndAtomicPatch(t *testing.T) {
	h, db := setupAPI(t)
	tenant := freshTenant(t, db, "scimren")
	token := scimToken(t, db, tenant, "okta")

	uid := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("ren@x.com", "g-ren-1", "eng")))
	gBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Engineers","members":[{"value":"` + uid + `"}]}`
	grec := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, gBody)
	if grec.Code != http.StatusCreated {
		t.Fatalf("create group: %d %s", grec.Code, grec.Body)
	}
	gid := scimID(t, grec)

	// 1. Rename via PATCH replace displayName — silently dropped before the fix.
	ren := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Platform Engineers"}]}`
	pr := scimReq(t, h, http.MethodPatch, "/scim/v2/Groups/"+gid, token, ren)
	if pr.Code != http.StatusOK {
		t.Fatalf("patch rename: %d %s", pr.Code, pr.Body)
	}
	if !strings.Contains(pr.Body.String(), "Platform Engineers") {
		t.Errorf("rename not applied in the PATCH response: %s", pr.Body)
	}
	g := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/"+gid, token, "")
	if !strings.Contains(g.Body.String(), "Platform Engineers") {
		t.Errorf("rename not persisted: %s", g.Body)
	}
	if !strings.Contains(g.Body.String(), uid) {
		t.Errorf("membership must survive a rename: %s", g.Body)
	}

	// An empty displayName is rejected up front, applying nothing.
	empty := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":""}]}`
	if er := scimReq(t, h, http.MethodPatch, "/scim/v2/Groups/"+gid, token, empty); er.Code != http.StatusBadRequest {
		t.Errorf("empty displayName = %d, want 400", er.Code)
	}

	// 2. Atomicity: one PATCH adding a valid member AND a malformed member id
	// must fail as a WHOLE — a real error (not 200, and not the old lying
	// 404) — and apply NOTHING from the request.
	u2 := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("ren2@x.com", "g-ren-2", "eng")))
	bad := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` +
		`{"op":"add","path":"members","value":[{"value":"` + u2 + `"}]},` +
		`{"op":"add","path":"members","value":[{"value":"not-a-uuid"}]}]}`
	br := scimReq(t, h, http.MethodPatch, "/scim/v2/Groups/"+gid, token, bad)
	if br.Code == http.StatusOK {
		t.Fatalf("a failed sync must not answer 200: %s", br.Body)
	}
	if br.Code == http.StatusNotFound {
		t.Fatalf("a write failure must not masquerade as 404: %s", br.Body)
	}
	after := scimReq(t, h, http.MethodGet, "/scim/v2/Groups/"+gid, token, "")
	if strings.Contains(after.Body.String(), u2) {
		t.Errorf("atomicity: the valid member from the failed PATCH must be rolled back: %s", after.Body)
	}
	if !strings.Contains(after.Body.String(), uid) {
		t.Errorf("pre-existing membership must be untouched by the failed PATCH: %s", after.Body)
	}
}

// TestSCIMGroupFilterAndDuplicateConflict (DPR-041/DPR-042): an IdP looks a
// group up by displayName before binding members, so the filter must select
// exactly that role — not the whole list — and pushing a group whose slug
// already exists is a 409 uniqueness conflict the IdP resolves by lookup, not
// a 400 schema error it gives up on.
func TestSCIMGroupFilterAndDuplicateConflict(t *testing.T) {
	h, db := setupAPI(t)
	tenant := freshTenant(t, db, "scimfilter")
	token := scimToken(t, db, tenant, "okta")

	ids := map[string]string{}
	for _, name := range []string{"Engineers", "Auditors"} {
		rec := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token,
			`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"`+name+`"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body)
		}
		ids[name] = scimID(t, rec)
	}

	rec := scimReq(t, h, http.MethodGet, "/scim/v2/Groups?filter=displayName%20eq%20%22Auditors%22", token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered list: %d %s", rec.Code, rec.Body)
	}
	var page struct {
		TotalResults int `json:"totalResults"`
		Resources    []struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
		} `json:"Resources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.TotalResults != 1 || len(page.Resources) != 1 || page.Resources[0].ID != ids["Auditors"] || page.Resources[0].DisplayName != "Auditors" {
		t.Fatalf("filter must select only Auditors: %s", rec.Body)
	}
	rec = scimReq(t, h, http.MethodGet, "/scim/v2/Groups?filter=displayName%20eq%20%22Nobody%22", token, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.TotalResults != 0 || len(page.Resources) != 0 {
		t.Fatalf("unknown name must match nothing: %s", rec.Body)
	}
	rec = scimReq(t, h, http.MethodGet, "/scim/v2/Groups", token, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.TotalResults < 2 {
		t.Fatalf("unfiltered list must still return every group: %s", rec.Body)
	}
	empty := url.Values{"filter": {`displayName eq ""`}}.Encode()
	rec = scimReq(t, h, http.MethodGet, "/scim/v2/Groups?"+empty, token, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalidFilter"`) {
		t.Fatalf("empty quoted group filter widened to all groups: %d %s", rec.Code, rec.Body)
	}

	dup := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Engineers"}`)
	if dup.Code != http.StatusConflict || !strings.Contains(dup.Body.String(), `"uniqueness"`) {
		t.Fatalf("duplicate group must be 409 uniqueness, got %d %s", dup.Code, dup.Body)
	}
}

// TestDirectorySyncTakesOverAPersonWhoWasThereFirst: the first administrator, or somebody added in
// the console, has an email address and no user name of a directory. An identity provider looks a
// person up by user name before it creates one. It used to find nobody, and the creation that
// followed was refused because the address was taken, so that person could never be synchronized.
func TestDirectorySyncTakesOverAPersonWhoWasThereFirst(t *testing.T) {
	h, db := setupAPI(t)
	const email = "first.admin@example.test"
	tenants := []string{freshTenant(t, db, "scimfirsta"), freshTenant(t, db, "scimfirstb")}
	var ids, tokens [2]string
	for i, tenant := range tenants {
		if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			person, err := (store.Users{}).Create(ctx, sc, email, "First Admin")
			if err == nil {
				ids[i] = person.ID
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		tokens[i] = scimToken(t, db, tenant, "okta")
	}
	lookup := func(i int, name string) []string {
		t.Helper()
		rec := scimReq(t, h, http.MethodGet, "/scim/v2/Users?"+url.Values{"filter": {`userName eq "` + name + `"`}}.Encode(), tokens[i], "")
		var page struct {
			Total     int `json:"totalResults"`
			Resources []struct{ ID, UserName string }
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil || page.Total != len(page.Resources) {
			t.Fatalf("look %s up: %d %s", name, rec.Code, rec.Body)
		}
		var found []string
		for _, each := range page.Resources {
			if each.UserName != name {
				t.Errorf("looked for %s, found %s", name, each.UserName)
			}
			found = append(found, each.ID)
		}
		return found
	}
	for i := range tenants {
		if found := lookup(i, email); len(found) != 1 || found[0] != ids[i] {
			t.Fatalf("tenant %d finds %v under the address, want its own %s", i, found, ids[i])
		}
	}

	// The directory takes the first tenant's person over and calls them by its own name. From then
	// on that name finds them, the address does not, and the other tenant sees no change.
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"fadmin","externalId":"okta-1","active":true,"emails":[{"value":"` + email + `","primary":true}]}`
	if rec := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+ids[0], tokens[0], body); rec.Code != http.StatusOK {
		t.Fatalf("take over: %d %s", rec.Code, rec.Body)
	}
	if found := lookup(0, "fadmin"); len(found) != 1 || found[0] != ids[0] {
		t.Errorf("the new name finds %v", found)
	}
	if found := lookup(0, email); len(found) != 0 {
		t.Errorf("the address still finds %v, although the person has a user name", found)
	}
	if found := lookup(1, email); len(found) != 1 || found[0] != ids[1] {
		t.Errorf("the other tenant's person changed: %v", found)
	}
	if found := lookup(1, "fadmin"); len(found) != 0 {
		t.Errorf("the other tenant finds %v", found)
	}
}

// A syntactically valid UUID from another tenant must fail just like a missing
// user, and roll back the rename and replacement of existing members.
func TestSCIMGroupForeignMemberPatchRollsBack(t *testing.T) {
	h, db := setupAPI(t)
	tenants := []string{freshTenant(t, db, "scimrefa"), freshTenant(t, db, "scimrefb")}
	tokens := []string{scimToken(t, db, tenants[0], "qa"), scimToken(t, db, tenants[1], "qa")}
	users := make([]string, 2)
	for i, token := range tokens {
		users[i] = scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", token, scimUserBody("member@example.test", "member", "qa")))
	}
	for i, token := range tokens {
		badCreate := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, `{"displayName":"Invalid","members":[{"value":"not-a-uuid"}]}`)
		if badCreate.Code != http.StatusBadRequest || !strings.Contains(badCreate.Body.String(), `"invalidValue"`) {
			t.Fatalf("malformed create member id = %d %s, want 400 invalidValue", badCreate.Code, badCreate.Body)
		}
		created := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", token, `{"displayName":"Original","members":[{"value":"`+users[i]+`"}]}`)
		if created.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", created.Code, created.Body)
		}
		path := "/scim/v2/Groups/" + scimID(t, created)
		before := scimReq(t, h, http.MethodGet, path, token, "").Body.String()
		for _, member := range []string{users[1-i], "00000000-0000-0000-0000-000000000099", "not-a-uuid"} {
			for _, op := range []string{"add", "replace"} {
				body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Must rollback"},{"op":"` + op + `","path":"members","value":[{"value":"` + member + `"}]}]}`
				got := scimReq(t, h, http.MethodPatch, path, token, body)
				if got.Code != http.StatusBadRequest {
					t.Fatalf("%s foreign/missing member: %d %s", op, got.Code, got.Body)
				}
				after := scimReq(t, h, http.MethodGet, path, token, "")
				if after.Code != http.StatusOK || after.Body.String() != before {
					t.Fatalf("failed PATCH changed group: %s", after.Body)
				}
			}
		}
		badRemove := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"not-a-uuid\"]"}]}`
		if got := scimReq(t, h, http.MethodPatch, path, token, badRemove); got.Code != http.StatusBadRequest || !strings.Contains(got.Body.String(), `"invalidValue"`) {
			t.Fatalf("malformed remove member id = %d %s, want 400 invalidValue", got.Code, got.Body)
		}
	}
}
