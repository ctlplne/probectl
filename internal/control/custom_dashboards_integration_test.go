// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestCustomDashboardsStayWithTheirOwnerAndTenant (blind test G4): a board is
// the owner's to change, readable in its tenant only when shared, invisible to
// every other tenant, and can never point at another tenant's test.
func TestCustomDashboardsStayWithTheirOwnerAndTenant(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	h := srv.Handler()
	ctx := context.Background()
	tenantA := freshTenant(t, db, "boards-a")
	tenantB := freshTenant(t, db, "boards-b")
	perms := []string{"metrics.read", "metrics.write"}
	owner := createUserWithPerms(t, db, tenantA, "owner@boards.test", nil, perms...)
	colleague := createUserWithPerms(t, db, tenantA, "other@boards.test", nil, perms...)
	outsider := createUserWithPerms(t, db, tenantB, "owner@boards.test", nil, perms...)

	testIn := func(tenant, name string) string {
		t.Helper()
		var id string
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			test, err := (store.Tests{}).Create(ctx, sc, store.TestInput{Name: name, Type: "icmp", Target: "192.0.2.5", IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true})
			if err == nil {
				id = test.ID
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	testA := testIn(tenantA, "checkout")
	testB := testIn(tenantB, "foreign")

	cookie := func(tenant, user, email string) *http.Cookie {
		t.Helper()
		sess, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenant, UserID: user, Email: email, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: auth.SessionCookie, Value: sess}
	}
	ownerC := cookie(tenantA, owner, "owner@boards.test")
	colleagueC := cookie(tenantA, colleague, "other@boards.test")
	outsiderC := cookie(tenantB, outsider, "owner@boards.test")
	// The control plane rotates a session cookie when its authorization
	// fingerprint changes; follow the replacement like a browser.
	sessionReq := func(t *testing.T, h http.Handler, method, path string, c *http.Cookie, body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := sessionReq(t, h, method, path, c, body)
		for _, next := range rec.Result().Cookies() {
			if next.Name == auth.SessionCookie && next.Value != "" {
				c.Value = next.Value
			}
		}
		return rec
	}

	body := func(name string, shared bool, testID string) string {
		return fmt.Sprintf(`{"name":%q,"shared":%t,"layout":{"window":"1h","panels":[
			{"kind":"test_metric","title":"Checkout latency","metric":"latency","test_ids":[%q],"width":"full"},
			{"kind":"stat","title":"Firing","metric":"firing_alerts"}]}}`, name, shared, testID)
	}

	// A board cannot name another tenant's test.
	if rec := sessionReq(t, h, http.MethodPost, "/v1/custom-dashboards", ownerC, body("NOC", false, testB)); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "not tests in this tenant") {
		t.Fatalf("a board naming another tenant's test = %d %s, want 422", rec.Code, rec.Body)
	}
	rec := sessionReq(t, h, http.MethodPost, "/v1/custom-dashboards", ownerC, body("NOC", false, testA))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created store.CustomDashboard
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	var layout customDashboardLayout
	if err := json.Unmarshal(created.Layout, &layout); err != nil || len(layout.Panels) != 2 || layout.Panels[1].ID != "p2" || layout.Panels[1].Width != "half" {
		t.Fatalf("stored layout = %s (%v), want generated ids and default widths", created.Layout, err)
	}
	path := "/v1/custom-dashboards/" + created.ID

	// Private: the colleague cannot see it, the outsider never can.
	for name, c := range map[string]*http.Cookie{"colleague": colleagueC, "outsider": outsiderC} {
		if code := sessionReq(t, h, http.MethodGet, path, c, "").Code; code != http.StatusNotFound {
			t.Fatalf("%s read a private board: %d", name, code)
		}
	}
	// Shared: readable in the tenant, still owner-only to change, still invisible elsewhere.
	if code := sessionReq(t, h, http.MethodPut, path, ownerC, body("NOC wall", true, testA)).Code; code != http.StatusOK {
		t.Fatalf("owner update = %d", code)
	}
	if code := sessionReq(t, h, http.MethodGet, path, colleagueC, "").Code; code != http.StatusOK {
		t.Fatalf("colleague read a shared board: %d, want 200", code)
	}
	if code := sessionReq(t, h, http.MethodPut, path, colleagueC, body("Hijacked", true, testA)).Code; code != http.StatusNotFound {
		t.Fatalf("colleague updated someone else's board: %d", code)
	}
	if code := sessionReq(t, h, http.MethodDelete, path, colleagueC, "").Code; code != http.StatusNotFound {
		t.Fatalf("colleague deleted someone else's board: %d", code)
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if code := sessionReq(t, h, method, path, outsiderC, body("x", true, testB)).Code; code != http.StatusNotFound {
			t.Fatalf("another tenant %s a board: %d", method, code)
		}
	}
	var listB customDashboardList
	if rec := sessionReq(t, h, http.MethodGet, "/v1/custom-dashboards", outsiderC, ""); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &listB) != nil || len(listB.Items) != 0 {
		t.Fatalf("another tenant listed boards: %s", rec.Body)
	}
	var listA customDashboardList
	if rec := sessionReq(t, h, http.MethodGet, "/v1/custom-dashboards", colleagueC, ""); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &listA) != nil || len(listA.Items) != 1 || listA.Items[0].Name != "NOC wall" {
		t.Fatalf("colleague list = %s, want the shared board", rec.Body)
	}

	// Every change is audited in the tenant's stream.
	var audited int
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantA)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND target = $2 AND action LIKE 'dashboard.custom_%'`, tenantA, created.ID).Scan(&audited)
	}); err != nil {
		t.Fatal(err)
	}
	if code := sessionReq(t, h, http.MethodDelete, path, ownerC, "").Code; code != http.StatusNoContent {
		t.Fatalf("owner delete = %d", code)
	}
	if audited != 2 {
		t.Fatalf("audit rows for create+update = %d, want 2", audited)
	}
	if code := sessionReq(t, h, http.MethodGet, path, ownerC, "").Code; code != http.StatusNotFound {
		t.Fatalf("deleted board still readable: %d", code)
	}
}
