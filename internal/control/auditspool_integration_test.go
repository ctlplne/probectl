// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestAuditSpoolRestartAppendsEachTenantsReadsToItsOwnChain (FX-48, F33): a
// replica serves sensitive reads for two tenants while its writer is fenced,
// then dies before appending their audit events. A new process on the same
// spool appends every one, once, to the reading tenant's own hash chain under
// FORCE RLS, each carrying its deferral ID and the restart mark, and both
// chains still verify.
func TestAuditSpoolRestartAppendsEachTenantsReadsToItsOwnChain(t *testing.T) {
	withSpoolKey(t)
	_, db := setupAPIServerWithLatest(t, nil)
	pool := db.Pool()
	a, b := freshTenant(t, db, "spool-a"), freshTenant(t, db, "spool-b")
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{a, b}); err != nil {
			t.Error(err)
		}
	})
	dir := t.TempDir()
	server := func() *Server {
		srv := New(&config.Config{HTTPAddr: ":0", HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "dev"},
			slog.New(slog.NewTextHandler(io.Discard, nil)), db, pool, nil, nil)
		if err := srv.WithAuditSpool(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
		return srv
	}
	first := server()
	// The writer is fenced: every route audit append is refused read-only.
	first.routeAudit = func(*http.Request, string, string, map[string]any) error { return readOnlyRefusal() }
	read := first.auditRoute(apiRoute{Method: http.MethodGet, Pattern: "/v1/tests"}, auditWrapped(auditFacetSensitiveRead),
		func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		})
	for _, tenant := range []string{a, b, a} {
		req := httptest.NewRequest(http.MethodGet, "/v1/tests", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{TenantID: tenant, UserID: "reader-" + tenant[:8]}))
		if err := read(httptest.NewRecorder(), req); err != nil {
			t.Fatalf("a fenced read was not served: %v", err)
		}
	}
	// The process dies here, with three events deferred and none appended.

	second := server()
	if second.deferredAudit.pending() != 3 {
		t.Fatalf("the restarted process recovered %d events, want 3", second.deferredAudit.pending())
	}
	if n := second.FlushDeferredAudit(t.Context()); n != 3 {
		t.Fatalf("appended %d recovered events, want 3", n)
	}
	for tenant, want := range map[string]int{a: 2, b: 1} {
		err := tenancy.InTenant(tenancy.WithTenant(t.Context(), tenancy.ID(tenant)), pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				rows, err := sc.Q.Query(ctx, `SELECT tenant_id::text, data->>'deferral_id',
					data->>'deferral_recovered_after_restart', data->>'deferred_reason'
					FROM audit_events WHERE data ? 'deferral_id'`)
				if err != nil {
					return err
				}
				defer rows.Close()
				ids := map[string]bool{}
				for rows.Next() {
					var owner, id, recovered, reason string
					if err := rows.Scan(&owner, &id, &recovered, &reason); err != nil {
						return err
					}
					if owner != tenant || id == "" || ids[id] || recovered != "true" || reason == "" {
						t.Errorf("tenant %s saw a recovered event it should not: owner=%s id=%s recovered=%s", tenant, owner, id, recovered)
					}
					ids[id] = true
				}
				if len(ids) != want {
					t.Errorf("tenant %s chain holds %d recovered reads, want %d", tenant, len(ids), want)
				}
				if err := rows.Err(); err != nil {
					return err
				}
				return audit.TenantVerify(ctx, sc)
			})
		if err != nil {
			t.Fatalf("tenant %s chain: %v", tenant, err)
		}
	}
	if files := spoolFiles(t, dir); len(files) != 0 {
		t.Fatalf("the drained spool left files: %v", files)
	}
}
