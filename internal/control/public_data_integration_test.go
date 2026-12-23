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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/publicdata"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/migrations"
)

// ownDatabase is a migrated database that this test alone uses, so that it hosts exactly the
// tenants the test makes: a fresh install has one. The test reaches it as an install does,
// with the login of deploy/compose/provision-app-login.sql, which may read little by itself.
func ownDatabase(t *testing.T) *store.DB {
	t.Helper()
	_, shared := setupAPIServerWithLatest(t, nil)
	name := fmt.Sprintf("probectl_public_data_%d", time.Now().UnixNano())
	if _, err := shared.Pool().Exec(t.Context(), `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	dsn, err := url.Parse(integrationDSN())
	if err != nil {
		t.Fatal(err)
	}
	dsn.Path = "/" + name
	owner, err := store.Open(t.Context(), dsn.String(), 2, 0, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	login := pgx.Identifier{name + "_login"}.Sanitize()
	var db *store.DB
	t.Cleanup(func() {
		if db != nil {
			db.Close()
		}
		owner.Close()
		for _, statement := range []string{`DROP DATABASE ` + pgx.Identifier{name}.Sanitize() + ` WITH (FORCE)`, `DROP ROLE IF EXISTS ` + login} {
			if _, err := shared.Pool().Exec(context.WithoutCancel(t.Context()), statement); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err := migrate.New(migrations.FS, nil).Apply(t.Context(), owner.Pool()); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE ROLE ` + login + ` LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB PASSWORD 'test-only'`,
		`GRANT probectl_app TO ` + login,
		`GRANT probectl_provider TO ` + login + ` WITH INHERIT FALSE, SET TRUE`,
	} {
		if _, err := owner.Pool().Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	dsn.User = url.UserPassword(name+"_login", "test-only")
	if db, err = store.Open(t.Context(), dsn.String(), 5, 0, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	return db
}

// Turning public data on lets the server fetch from outside, for everyone it hosts. So it takes
// an explicit act, on an install that hosts one organization, and leaves an audit record.
func TestPublicDataIsTurnedOnByTheOnlyTenantsAdministrator(t *testing.T) {
	db := ownDatabase(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{AuthMode: "session", DeploymentProfile: "single", PublicDataConsole: true, PublicDataFixed: map[publicdata.Source]bool{publicdata.Threats: false}}
	replica := func(cfg *config.Config) *Server {
		return New(cfg, log, db, db.Pool(), nil, nil).WithPublicData(BuildPublicData(cfg, db.Pool(), log))
	}
	first, second := replica(cfg), replica(cfg)
	tenant := string(tenancy.DefaultTenantID)
	admin := &auth.Principal{TenantID: tenant, UserID: "00000000-0000-0000-0000-0000000000aa", Email: "ada@example.test"}
	list := func(s *Server) publicDataList {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/public-data", nil)
		var out publicDataList
		if err := s.handleListPublicData(w, r.WithContext(auth.WithPrincipal(tenancy.WithTenant(r.Context(), tenancy.ID(tenant)), admin))); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Items) != len(publicdata.Sources()) {
			t.Fatalf("the list holds %d sources (%v)", len(out.Items), err)
		}
		return out
	}
	on := func(s *Server) string {
		var out []string
		for _, item := range list(s).Items {
			if item.On {
				out = append(out, string(item.Source)+" by "+item.ChangedBy)
			}
		}
		return strings.Join(out, ", ")
	}
	put := func(s *Server, source, body string) error {
		r := httptest.NewRequest(http.MethodPut, "/v1/public-data/"+source, strings.NewReader(body))
		r.SetPathValue("source", source)
		return s.handleSwitchPublicData(httptest.NewRecorder(), r.WithContext(auth.WithPrincipal(tenancy.WithTenant(r.Context(), tenancy.ID(tenant)), admin)))
	}
	refused := func(what string, err error, want apierror.Kind, says string) {
		t.Helper()
		var api *apierror.Error
		if !errors.As(err, &api) || api.Kind != want || !strings.Contains(api.Error(), says) {
			t.Errorf("%s: %v, want a refusal that says %q", what, err, says)
		}
	}

	if got := list(first); on(first) != "" || !got.Changeable || got.Reason != "" {
		t.Fatalf("a fresh install fetches %q (changeable: %t, %s), want nothing until someone says so", on(first), got.Changeable, got.Reason)
	}
	refused("an answer without a choice", put(first, "outages", `{}`), apierror.KindValidation, "on is required")
	refused("an unknown source", put(first, "weather", `{"on":true}`), apierror.KindNotFound, "not found")
	refused("a source that a setting decides", put(first, "threats", `{"on":true}`), apierror.KindConflict, "a setting on the server decides")
	if err := put(first, "outages", `{"on":true}`); err != nil {
		t.Fatal(err)
	}
	if got := on(first); got != "outages by "+admin.Email || !first.publicDataOn(publicdata.Outages) {
		t.Fatalf("on: %q", got)
	}
	if second.publicDataOn(publicdata.Outages) {
		t.Fatal("the other replica knows before it looked")
	}
	if err := second.publicData.Apply(t.Context()); err != nil || !second.publicDataOn(publicdata.Outages) {
		t.Fatalf("the other replica did not follow (%v)", err)
	}
	var trail string
	if err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.DefaultTenantID), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		return sc.Q.QueryRow(ctx, `SELECT string_agg(actor||' '||action||' '||target||' '||(data->>'on'), ',' ORDER BY seq) FROM audit_events WHERE action=$1`, publicDataAuditAction).Scan(&trail)
	}); err != nil || trail != admin.Email+" public_data.switch outages true" {
		t.Fatalf("the audit trail says %q (%v)", trail, err)
	}

	locked := replica(&config.Config{AuthMode: "session", DeploymentProfile: "single"})
	refused("an install whose operator keeps it off", put(locked, "networks", `{"on":true}`), apierror.KindForbidden, "keeps public data off")
	if on(locked) != "" {
		t.Error("a choice made before the operator locked it still counts")
	}
	hosted := replica(&config.Config{AuthMode: "session", DeploymentProfile: "multi-tenant", PublicDataConsole: true})
	refused("a hosting profile", put(hosted, "networks", `{"on":true}`), apierror.KindForbidden, "more than one organization")

	if _, err := store.NewTenants(db.Pool()).Create(t.Context(), "second", "Second"); err != nil {
		t.Fatal(err)
	}
	refused("an install with a second tenant", put(first, "networks", `{"on":true}`), apierror.KindForbidden, "more than one organization")
	if got := list(first); got.Changeable || got.Reason == "" {
		t.Error("the list still offers a switch that is refused")
	}
}
