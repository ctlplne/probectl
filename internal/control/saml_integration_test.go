// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport/samlidp"
)

// samlBrowser plays the browser between the control plane and the IdP.
type samlBrowser struct {
	t       *testing.T
	h       http.Handler
	tenant  string
	request *http.Cookie
}

// start opens /auth/saml/{tenant}/login and returns the IdP redirect.
func (b *samlBrowser) start() string {
	b.t.Helper()
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/saml/"+b.tenant+"/login", nil))
	if rec.Code != http.StatusFound {
		b.t.Fatalf("login = %d %s", rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == samlRequestCookie {
			if c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly {
				b.t.Fatalf("request cookie must be Secure, HttpOnly, SameSite=None: %+v", c)
			}
			b.request = c
		}
	}
	if b.request == nil {
		b.t.Fatal("login set no request cookie")
	}
	return rec.Header().Get("Location")
}

// post posts a SAMLResponse to an ACS with the browser's request cookie (if
// any) and an optional existing session cookie, as the IdP's form would.
func (b *samlBrowser) post(acsTenant, samlResponse string, session *http.Cookie) *httptest.ResponseRecorder {
	b.t.Helper()
	form := url.Values{"SAMLResponse": {samlResponse}}
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/"+acsTenant+"/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://idp.test")
	if b.request != nil {
		req.AddCookie(b.request)
	}
	if session != nil {
		req.AddCookie(session)
	}
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	return rec
}

func sessionCookieFrom(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookie && c.Value != "" {
			return c
		}
	}
	return nil
}

// TestSAMLSignInIsTenantBoundSignedAndSingleUse (blind test G2): a tenant
// admin configures a SAML IdP through the API; a user signs in SP-initiated
// and lands in that tenant's directory with a session; the same response is
// refused a second time, at another tenant's ACS, unsigned, or without the
// browser's own request; /auth/login hands a SAML tenant to its IdP.
func TestSAMLSignInIsTenantBoundSignedAndSingleUse(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	srv.cfg.SAMLBaseURL = "https://probectl.test"
	h := srv.Handler()
	ctx := context.Background()
	tenantA := freshTenant(t, db, "saml-a")
	tenantB := freshTenant(t, db, "saml-b")
	idp := samlidp.New(t)

	// 1. The tenant admin configures SAML through the API.
	admin := createUserWithPerms(t, db, tenantA, "root@saml-a.test", nil, "directory.read", "directory.write")
	sess, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenantA, UserID: admin, Email: "root@saml-a.test", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookie, Value: sess}
	follow := func(rec *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		if next := sessionCookieFrom(rec); next != nil {
			adminCookie.Value = next.Value
		}
		return rec
	}
	bad := follow(sessionReq(t, h, http.MethodPut, "/v1/identity/saml", adminCookie, `{"idp_metadata_xml":"<html/>"}`))
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-SAML metadata = %d %s, want 422", bad.Code, bad.Body)
	}
	body, _ := json.Marshal(map[string]any{"idp_metadata_xml": string(idp.Metadata)})
	put := follow(sessionReq(t, h, http.MethodPut, "/v1/identity/saml", adminCookie, string(body)))
	if put.Code != http.StatusOK {
		t.Fatalf("set SAML = %d %s", put.Code, put.Body)
	}
	var settings samlSettingsResponse
	if err := json.Unmarshal(put.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	wantEntity := "https://probectl.test/auth/saml/" + tenantA + "/metadata"
	if !settings.Configured || !settings.Enabled || settings.IDPEntityID != "https://idp.test/metadata" ||
		settings.SPEntityID != wantEntity || settings.ACSURL != "https://probectl.test/auth/saml/"+tenantA+"/acs" {
		t.Fatalf("settings = %+v", settings)
	}
	// Tenant B trusts the same IdP (a shared corporate IdP is common).
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantB)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (store.TenantSAMLs{}).Put(ctx, sc, store.TenantSAMLInput{IDPMetadataXML: string(idp.Metadata), IDPEntityID: "https://idp.test/metadata", Enabled: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The IdP admin registers both service providers from their metadata.
	for _, tenant := range []string{tenantA, tenantB} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/saml/"+tenant+"/metadata", nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/auth/saml/"+tenant+"/acs") {
			t.Fatalf("SP metadata for %s = %d %s", tenant, rec.Code, rec.Body)
		}
		idp.Register(t, rec.Body.Bytes())
	}

	// 2. /auth/login sends a SAML tenant to its IdP.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login?tenant="+tenantA, nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/saml/"+tenantA+"/login" {
		t.Fatalf("/auth/login = %d → %q, want the tenant's SAML login", rec.Code, rec.Header().Get("Location"))
	}

	// 3. A user signs in, SP-initiated, even with a stale session cookie
	// riding the IdP's cross-site POST (the CSRF guard exempts only the ACS).
	browser := &samlBrowser{t: t, h: h, tenant: tenantA}
	response := idp.SignIn(t, browser.start())
	done := browser.post(tenantA, response, &http.Cookie{Name: auth.SessionCookie, Value: "stale"})
	if done.Code != http.StatusSeeOther || done.Header().Get("Location") != "/" {
		t.Fatalf("ACS = %d %s", done.Code, done.Body)
	}
	session := sessionCookieFrom(done)
	if session == nil {
		t.Fatal("ACS set no session cookie")
	}
	me := sessionReq(t, h, http.MethodGet, "/v1/me", session, "")
	var who map[string]any
	if me.Code != http.StatusOK || json.Unmarshal(me.Body.Bytes(), &who) != nil ||
		who["email"] != "ada@corp.example" || who["tenant_id"] != tenantA {
		t.Fatalf("/v1/me = %d %s, want ada in tenant A", me.Code, me.Body)
	}

	// 4. The same response cannot sign in again, even with a forged request
	// cookie naming its InResponseTo.
	inResponseTo := samlInResponseTo(t, response)
	replay := &samlBrowser{t: t, h: h, tenant: tenantA, request: &http.Cookie{Name: samlRequestCookie, Value: inResponseTo}}
	if rec := replay.post(tenantA, response, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed response = %d %s, want 401", rec.Code, rec.Body)
	}

	// 5. A fresh response for tenant A is refused at tenant B's ACS.
	browserB := &samlBrowser{t: t, h: h, tenant: tenantA}
	forA := idp.SignIn(t, browserB.start())
	if rec := browserB.post(tenantB, forA, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("tenant A's response at tenant B = %d %s, want 401", rec.Code, rec.Body)
	}

	// 6. Without the browser's own request (unsolicited/IdP-initiated) it is refused.
	unsolicited := &samlBrowser{t: t, h: h, tenant: tenantA}
	fresh := idp.SignIn(t, (&samlBrowser{t: t, h: h, tenant: tenantA}).start())
	if rec := unsolicited.post(tenantA, fresh, nil); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "no SAML sign-in was started") {
		t.Fatalf("unsolicited response = %d %s, want 401 naming the missing request", rec.Code, rec.Body)
	}

	// 7. An assertion stripped of its signature is refused with the reason.
	browserU := &samlBrowser{t: t, h: h, tenant: tenantA}
	unsigned := stripAssertionSignature(t, idp.SignIn(t, browserU.start()))
	if rec := browserU.post(tenantA, unsigned, nil); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "not signed") {
		t.Fatalf("unsigned assertion = %d %s, want 401 naming the missing signature", rec.Code, rec.Body)
	}

	// 8. Tenant A's directory has ada (with a login audit); tenant B's does not.
	var inA, inB, logins int
	for tenant, n := range map[string]*int{tenantA: &inA, tenantB: &inB} {
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT count(*) FROM users WHERE tenant_id = $1 AND email = 'ada@corp.example'`, tenant).Scan(n)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantA)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'auth.login' AND actor = 'ada@corp.example'`, tenantA).Scan(&logins)
	}); err != nil {
		t.Fatal(err)
	}
	if inA != 1 || inB != 0 || logins != 1 {
		t.Fatalf("ada in A=%d B=%d with %d login audits, want 1/0/1", inA, inB, logins)
	}

	// 9. Removing SAML hands /auth/login back to OIDC.
	if rec := follow(sessionReq(t, h, http.MethodDelete, "/v1/identity/saml", adminCookie, "")); rec.Code != http.StatusNoContent {
		t.Fatalf("remove SAML = %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login?tenant="+tenantA, nil))
	if strings.Contains(rec.Header().Get("Location"), "/auth/saml/") {
		t.Fatalf("after removal /auth/login still goes to SAML: %q", rec.Header().Get("Location"))
	}
}

// A tenant admin gives the address that people sign in at, so SAML needs no setting of the
// operator and no restart. The Host of a request never decides it, another tenant is not
// affected, and the operator's own address goes first.
func TestATenantAdminGivesTheAddressOfItsSAMLSignIn(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	srv.cfg.SAMLBaseURL = ""
	h := srv.Handler()
	tenant, other := freshTenant(t, db, "saml-own"), freshTenant(t, db, "saml-other")
	idp := samlidp.New(t)
	admin := createUserWithPerms(t, db, tenant, "root@saml-own.test", nil, "directory.read", "directory.write")
	sess, err := srv.sessions.Issue(t.Context(), auth.Session{TenantID: tenant, UserID: admin, Email: "root@saml-own.test", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookie, Value: sess}
	call := func(method, address string, want int) (settings samlSettingsResponse) {
		t.Helper()
		body := ""
		if method == http.MethodPut {
			raw, _ := json.Marshal(map[string]any{"idp_metadata_xml": string(idp.Metadata), "base_url": address})
			body = string(raw)
		}
		rec := sessionReq(t, h, method, "/v1/identity/saml", cookie, body)
		if next := sessionCookieFrom(rec); next != nil {
			cookie.Value = next.Value
		}
		if rec.Code != want {
			t.Fatalf("%s with address %q = %d %s, want %d", method, address, rec.Code, rec.Body, want)
		}
		if want == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &settings); err != nil {
				t.Fatal(err)
			}
		}
		return settings
	}
	path := "/auth/saml/" + tenant
	if got := call(http.MethodGet, "", http.StatusOK); got.SPPath != path || got.BaseURL != "" || got.BaseURLFixed || got.SPEntityID != "" || got.Unavailable == "" {
		t.Fatalf("before anybody gave an address: %+v", got)
	}
	for _, bad := range []string{"http://probectl.own.test", "https://probectl.own.test/console", "https://me@probectl.own.test", "probectl.own.test"} {
		call(http.MethodPut, bad, http.StatusUnprocessableEntity)
	}
	got := call(http.MethodPut, "https://probectl.own.test:8443/", http.StatusOK)
	if got.BaseURL != "https://probectl.own.test:8443" || got.BaseURLFixed || got.SPEntityID != "https://probectl.own.test:8443"+path+"/metadata" || got.Unavailable != "" {
		t.Fatalf("saved: %+v", got)
	}

	// Whatever host a request names, the provider is told the saved address.
	metadata := func(tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://evil.test/auth/saml/"+tenant+"/metadata", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := metadata(tenant)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://probectl.own.test:8443"+path+"/acs") || strings.Contains(rec.Body.String(), "evil.test") {
		t.Fatalf("metadata = %d %s", rec.Code, rec.Body)
	}
	if rec := metadata(other); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("metadata of a tenant without an address = %d %s, want 503", rec.Code, rec.Body)
	}
	idp.Register(t, rec.Body.Bytes())
	browser := &samlBrowser{t: t, h: h, tenant: tenant}
	if done := browser.post(tenant, idp.SignIn(t, browser.start()), nil); done.Code != http.StatusSeeOther || sessionCookieFrom(done) == nil {
		t.Fatalf("sign-in at the saved address = %d %s", done.Code, done.Body)
	}

	srv.cfg.SAMLBaseURL = "https://operator.test"
	if got := call(http.MethodGet, "", http.StatusOK); got.BaseURL != "https://operator.test" || !got.BaseURLFixed || got.SPEntityID != "https://operator.test"+path+"/metadata" {
		t.Fatalf("with the operator's address: %+v", got)
	}
	call(http.MethodPut, "https://probectl.own.test:8443", http.StatusUnprocessableEntity)
	call(http.MethodPut, "", http.StatusOK)
}

func samlInResponseTo(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	return doc.Root().SelectAttrValue("InResponseTo", "")
}

func stripAssertionSignature(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	a := doc.FindElement("//Assertion")
	for _, c := range a.ChildElements() {
		if c.Tag == "Signature" {
			a.RemoveChild(c)
		}
	}
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}
