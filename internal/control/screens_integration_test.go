// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A screen in the hallway was signed in as the person who had set it up, with the whole product one click away, until the
// session ended half an hour later.
func TestAScreenShowsItsBoardAndNothingElse(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	tenant, elsewhere := freshTenant(t, db, "screens"), freshTenant(t, db, "screens-elsewhere")
	// Robin may do much more than a screen, and may not read agents.
	rights := []string{permSecurityKeys, ai.PermMetricsRead, permMetricsWrite, permTestRead, permTestWrite, permAlertRead, permIncidentRead, permIncidentWrite, permAuditRead}
	robin, asRobin := directoryPrincipal(t, db, tenant, "robin@example.com", rights...)
	_, asKim := directoryPrincipal(t, db, tenant, "kim@example.com", ai.PermMetricsRead, permMetricsWrite)
	_, asStranger := directoryPrincipal(t, db, elsewhere, "eve@example.com", rights...)

	board := func(token, name string) string {
		t.Helper()
		rec := bearerReq(t, h, http.MethodPost, "/v1/custom-dashboards", tenant, token, map[string]any{"name": name,
			"layout": map[string]any{"window": "1h", "panels": []map[string]any{{"kind": "verdict", "title": "Is all well?"}}}})
		var made store.CustomDashboard
		if mustJSON(t, rec, &made); rec.Code != http.StatusCreated {
			t.Fatalf("board = %d %s", rec.Code, rec.Body)
		}
		return made.ID
	}
	hallway, private := board(asRobin, "Hallway"), board(asKim, "Kim's own")
	codeFor := func(who, tenant, id string, want int) string {
		t.Helper()
		rec := bearerReq(t, h, http.MethodPost, "/v1/custom-dashboards/"+id+"/screens", tenant, who, map[string]any{"name": "2nd floor"})
		if rec.Code != want {
			t.Fatalf("code for a screen = %d %s, want %d", rec.Code, rec.Body, want)
		}
		var got struct{ Code string }
		mustJSON(t, rec, &got)
		return got.Code
	}
	codeFor(asKim, tenant, private, http.StatusForbidden)         // may not make credentials
	codeFor(asRobin, tenant, private, http.StatusNotFound)        // not shared with Robin
	codeFor(asStranger, elsewhere, hallway, http.StatusNotFound)  // of another tenant
	code := codeFor(asRobin, tenant, hallway, http.StatusCreated) // as it should be
	if len(code) != 9 || code[4] != '-' {
		t.Fatalf("code = %q, want two groups of four", code)
	}

	// signIn is what somebody does at the screen.
	signIn := func(code string) (*http.Cookie, *httptest.ResponseRecorder) {
		t.Helper()
		rec := apiReq(t, h, http.MethodPost, "/auth/screen", "", map[string]any{"code": code})
		for _, c := range rec.Result().Cookies() {
			if c.Name == screenCookie {
				return c, rec
			}
		}
		return nil, rec
	}
	if cookie, rec := signIn("ABCD-2345"); cookie != nil || rec.Code != http.StatusUnauthorized {
		t.Fatalf("a made-up code = %d %s", rec.Code, rec.Body)
	}
	screen, rec := signIn(" " + strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	if screen == nil || rec.Code != http.StatusNoContent || !screen.HttpOnly || screen.SameSite != http.SameSiteStrictMode {
		t.Fatalf("signing in = %d %s, cookie %+v", rec.Code, rec.Body, screen)
	}
	if cookie, rec := signIn(code); cookie != nil || rec.Code != http.StatusUnauthorized {
		t.Fatalf("the code again, at a second screen = %d %s", rec.Code, rec.Body)
	}

	at := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		return withCookie(t, h, method, path, screen)
	}
	for _, path := range []string{"/v1/me", "/v1/custom-dashboards/" + hallway, "/v1/tests?limit=50", "/v1/incidents", "/v1/alerts/active"} {
		if rec := at(http.MethodGet, path); rec.Code != http.StatusOK {
			t.Errorf("the screen asks for %s = %d %s", path, rec.Code, rec.Body)
		}
	}
	if me := at(http.MethodGet, "/v1/me").Body.String(); !strings.Contains(me, `"screen":{"dashboard_id":"`+hallway+`"}`) || strings.Contains(me, ".write") || strings.Contains(me, permSecurityKeys) {
		t.Errorf("who the screen is = %s, want its board, and rights to read only", me)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/v1/custom-dashboards"}, {http.MethodGet, "/v1/custom-dashboards/" + private}, {http.MethodGet, "/v1/audit"},
		{http.MethodGet, "/v1/api-tokens"}, {http.MethodPost, "/v1/api-tokens"}, {http.MethodPost, "/v1/tests"},
		{http.MethodDelete, "/v1/custom-dashboards/" + hallway}, {http.MethodPost, "/v1/custom-dashboards/" + hallway + "/screens"},
		{http.MethodPost, "/v1/grafana/api/v1/query_range"}, {http.MethodGet, "/v1/nothing"},
		{http.MethodGet, "/v1/grafana/api/v1/query_range?query=probectl_endpoint_wifi_rssi_dbm"}, // no panel draws the laptops
		{http.MethodGet, "/v1/grafana/api/v1/query_range?query=%7B__name__%3D~%22probectl_probe_.*%22%7D"},
		{http.MethodGet, "/v1/agents"}, // the screen may, and Robin may not
	} {
		if rec := at(c.method, c.path); rec.Code != http.StatusForbidden {
			t.Errorf("the screen asks for %s %s = %d, want 403: %s", c.method, c.path, rec.Code, rec.Body)
		}
	}

	// What is in the cookie is of no use anywhere else, and neither is a code.
	unused := codeFor(asRobin, tenant, hallway, http.StatusCreated)
	for name, token := range map[string]string{"the credential of the screen": screen.Value, "a code": unused, "a code as it is stored": "screen code " + strings.ReplaceAll(unused, "-", "")} {
		if rec := bearerReq(t, h, http.MethodGet, "/v1/me", tenant, token, nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s as a token = %d, want 401", name, rec.Code)
		}
		if p, err := srv.MCPAuthenticator().Authenticate(context.Background(), token); err == nil {
			t.Errorf("%s for MCP: it is %+v", name, p)
		}
	}
	if rec := withCookie(t, h, http.MethodGet, "/v1/me", &http.Cookie{Name: screenCookie, Value: asRobin}); rec.Code != http.StatusUnauthorized {
		t.Errorf("Robin's own token in the cookie of a screen = %d, want 401", rec.Code)
	}

	// It is in the list of tokens, without the codes, and the trail says how it came to be.
	var tokens struct{ Items []store.TokenInfo }
	mustJSON(t, bearerReq(t, h, http.MethodGet, "/v1/api-tokens", tenant, asRobin, nil), &tokens)
	id := ""
	for _, token := range tokens.Items {
		if markOf(token.Scopes, screenCodeMark) != "" {
			t.Errorf("the list of tokens has a code: %+v", token)
		}
		if token.Name == "Screen: 2nd floor" && token.RevokedAt == nil {
			id = token.ID
		}
	}
	audited := bearerReq(t, h, http.MethodGet, "/v1/audit?limit=200", tenant, asRobin, nil).Body.String()
	if id == "" || !strings.Contains(audited, `"screen.code"`) || !strings.Contains(audited, `"screen.sign_in"`) || strings.Contains(audited, code) || strings.Contains(audited, screen.Value) {
		t.Fatalf("token %q, audit %s; want the screen in both, and no secret", id, audited)
	}

	// It asks for the same things all day and all night, which fills no trail.
	for range 5 {
		at(http.MethodGet, "/v1/tests")
	}
	reads := 0
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'access.read.tests' AND data->>'screen' = 'true'`).Scan(&reads)
	}); err != nil || reads != 1 {
		t.Fatalf("the trail has %d reads of the tests by the screen (%v), want one for this hour", reads, err)
	}

	// It ends when somebody ends it, and with the person it belongs to.
	if rec := bearerReq(t, h, http.MethodDelete, "/v1/api-tokens/"+id, tenant, asRobin, nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if rec := at(http.MethodGet, "/v1/me"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a revoked screen = %d, want 401", rec.Code)
	}
	screen, _ = signIn(unused)
	if screen == nil || at(http.MethodGet, "/v1/me").Code != http.StatusOK {
		t.Fatal("the second code signs in no screen")
	}
	late := codeFor(asRobin, tenant, hallway, http.StatusCreated)
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := sc.Q.Exec(ctx, `UPDATE users SET status = 'suspended' WHERE id = $1`, robin)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if rec := at(http.MethodGet, "/v1/me"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the screen of somebody who has left = %d, want 401", rec.Code)
	}
	if cookie, rec := signIn(late); cookie != nil || rec.Code != http.StatusUnauthorized {
		t.Fatalf("a code of somebody who has left = %d", rec.Code)
	}

	// Nobody can guess on, and whoever mistypes in the hallway does not lock out the office.
	locked := false
	for range 20 {
		_, rec := signIn("ABCD-2345")
		locked = locked || rec.Code == http.StatusTooManyRequests
	}
	if !locked {
		t.Error("twenty wrong codes, and no lock")
	}
	if rec := apiReq(t, h, http.MethodGet, "/auth/login", "", nil); rec.Code == http.StatusTooManyRequests {
		t.Error("wrong codes of a screen lock out the sign-in of people")
	}
}

// A code is good for ten minutes.
func TestTheCodeOfAScreenEnds(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	tenant := freshTenant(t, db, "screens-late")
	user, _ := directoryPrincipal(t, db, tenant, "robin@example.com", ai.PermMetricsRead)
	code, err := newScreenCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.NewMCPTokens(db.Pool()).CreateWithLifetime(context.Background(), tenant, user, "Screen: late", screenCodeHash(code),
		time.Now().Add(-time.Minute), []string{screenCodeMark + "365:11111111-1111-4111-8111-111111111111"}); err != nil {
		t.Fatal(err)
	}
	if rec := apiReq(t, srv.Handler(), http.MethodPost, "/auth/screen", "", map[string]any{"code": code}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a code that has ended = %d %s", rec.Code, rec.Body)
	}
}
