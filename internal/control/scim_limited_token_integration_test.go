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
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A directory-sync token that names its roles hands out those and nothing
// else. It cannot see or join another group, make one, or change someone who
// holds another role: rewriting an administrator's address would be a way in.
func TestSCIMTokenLimitedToRolesCannotReachAnAdministrator(t *testing.T) {
	h, db := setupAPI(t)
	tenant, other := freshTenant(t, db, "scim-limited"), freshTenant(t, db, "scim-limited-b")
	adminRole, adminUser := seedAdminWithMember(t, db, tenant)
	var viewerRole, otherViewer, scopedAdmin string
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		role, err := (store.Roles{}).GetBySlug(ctx, sc, "viewer")
		if err != nil {
			return err
		}
		viewerRole = role.ID
		u, err := (store.Users{}).Create(ctx, sc, "project-admin@x.test", "Project admin")
		if err != nil {
			return err
		}
		scopedAdmin = u.ID
		_, err = sc.Q.Exec(ctx, `INSERT INTO role_bindings (tenant_id, subject_type, subject_id, role_id, scope_type, scope_id)
			VALUES ($1, 'user', $2, $3, 'project', gen_random_uuid())`, tenant, u.ID, adminRole)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(other)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		if err := (store.Roles{}).EnsureSystemRoles(ctx, sc); err != nil {
			return err
		}
		role, err := (store.Roles{}).GetBySlug(ctx, sc, "viewer")
		if err == nil {
			otherViewer = role.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	mint := func(name string, roles []string) string {
		t.Helper()
		body := map[string]any{"name": name}
		if roles != nil {
			body["roles"] = roles
		}
		rec := apiReq(t, h, http.MethodPost, "/v1/directory/scim-tokens", tenant, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %v: %d %s", body, rec.Code, rec.Body)
		}
		var out struct {
			Token string   `json:"token"`
			Roles []string `json:"roles"`
		}
		mustJSON(t, rec, &out)
		if (roles == nil) != (out.Roles == nil) || !slices.Equal(out.Roles, roles) {
			t.Fatalf("the answer names roles %v, want %v", out.Roles, roles)
		}
		return out.Token
	}
	limited, full := mint("limited", []string{"viewer"}), mint("full", nil)
	for _, bad := range []map[string]any{{"roles": []string{}}, {"roles": []string{"viewer", "nope"}}} {
		if rec := apiReq(t, h, http.MethodPost, "/v1/directory/scim-tokens", tenant, bad); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("create %v: %d %s, want 422", bad, rec.Code, rec.Body)
		}
	}
	if list := apiReq(t, h, http.MethodGet, "/v1/directory/scim-tokens", tenant, nil).Body.String(); strings.Count(list, `"roles"`) != 1 || !strings.Contains(list, `"roles":["viewer"]`) {
		t.Errorf("the token list does not say which token is limited: %s", list)
	}

	member := scimID(t, scimReq(t, h, http.MethodPost, "/scim/v2/Users", limited, scimUserBody("new@x.test", "n1", "ops")))
	const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`
	join := patch + `{"op":"add","path":"members","value":[{"value":"` + member + `"}]}]}`
	deactivate := patch + `{"op":"replace","path":"active","value":false}]}`
	intruder := scimUserBody("intruder@x.test", "x", "ops")
	for _, tc := range []struct {
		name, token, method, path, body string
		want                            int
	}{
		{"join its own group", limited, http.MethodPatch, "/scim/v2/Groups/" + viewerRole, join, http.StatusOK},
		{"join Administrator", limited, http.MethodPatch, "/scim/v2/Groups/" + adminRole, join, http.StatusNotFound},
		{"read Administrator", limited, http.MethodGet, "/scim/v2/Groups/" + adminRole, "", http.StatusNotFound},
		{"join another tenant's group", limited, http.MethodPatch, "/scim/v2/Groups/" + otherViewer, join, http.StatusNotFound},
		{"make a group", limited, http.MethodPost, "/scim/v2/Groups", `{"displayName":"ir-investigator"}`, http.StatusForbidden},
		{"rewrite an administrator", limited, http.MethodPut, "/scim/v2/Users/" + adminUser, intruder, http.StatusForbidden},
		{"deactivate an administrator", limited, http.MethodPatch, "/scim/v2/Users/" + adminUser, deactivate, http.StatusForbidden},
		{"delete an administrator", limited, http.MethodDelete, "/scim/v2/Users/" + adminUser, "", http.StatusForbidden},
		{"rewrite the administrator of one project", limited, http.MethodPut, "/scim/v2/Users/" + scopedAdmin, intruder, http.StatusForbidden},
		{"change its own member", limited, http.MethodPatch, "/scim/v2/Users/" + member, deactivate, http.StatusOK},
		{"a full token still joins Administrator", full, http.MethodPatch, "/scim/v2/Groups/" + adminRole, join, http.StatusOK},
		{"and the member is now out of reach", limited, http.MethodDelete, "/scim/v2/Users/" + member, "", http.StatusForbidden},
	} {
		if rec := scimReq(t, h, tc.method, tc.path, tc.token, tc.body); rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}

	byName := "/scim/v2/Groups?" + url.Values{"filter": {`displayName eq "Administrator"`}}.Encode()
	for _, tc := range []struct {
		name, token, path string
		want              int
	}{
		{"a limited token lists its own group", limited, "/scim/v2/Groups", 1},
		{"a limited token looks for Administrator", limited, byName, 0},
		{"a full token lists every group", full, "/scim/v2/Groups", 3},
		{"a full token looks for Administrator", full, byName, 1},
	} {
		if got := scimList(t, scimReq(t, h, http.MethodGet, tc.path, tc.token, "")); got.TotalResults != tc.want || len(got.Resources) != tc.want {
			t.Errorf("%s: %+v, want %d", tc.name, got, tc.want)
		}
	}
}
