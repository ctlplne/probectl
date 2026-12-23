// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && !probectl_core

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/bus"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestOneShotCommandsRouteSiloedTenants (DPR-045): before any DB-backed
// one-shot command runs, dispatchDBCommand installs the tenancy router the
// serving process uses, so a siloed tenant's rows go to its own schema — the
// place the control plane later looks — instead of the pooled public schema.
// The router is observed through the search_path it sets; provisioning the
// schema itself is the provisioner's job and is covered in ee/silo.
func TestOneShotCommandsRouteSiloedTenants(t *testing.T) {
	db := setupBootstrapAdminDB(t)
	pool := db.Pool()
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	slug := fmt.Sprintf("dpr045-%d", time.Now().UnixNano())
	var siloed string
	if err := pool.QueryRow(ctx,
		`INSERT INTO tenants (slug, name, isolation_model, residency) VALUES ($1, $1, 'siloed', '') RETURNING id::text`,
		slug).Scan(&siloed); err != nil {
		t.Fatalf("create siloed tenant: %v", err)
	}
	detachTenancyRouterAfter(t)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, siloed) })
	searchPath := func(tenantID string) string {
		t.Helper()
		var path string
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SHOW search_path`).Scan(&path)
		})
		if err != nil {
			t.Fatalf("search_path for %s: %v", tenantID, err)
		}
		return path
	}

	// Without the router (the old one-shot behavior) the siloed tenant is
	// served from the pooled schema.
	tenancy.SetRouter(nil)
	if p := searchPath(siloed); strings.Contains(p, "t_") {
		t.Fatalf("precondition: no router yet, but search_path = %q", p)
	}

	// What dispatchDBCommand does before bootstrap-admin, mcp-token, ...:
	if err := attachEETenancyRouter(&config.Config{}, pool, log); err != nil {
		t.Fatalf("attach tenancy router: %v", err)
	}
	// DPR-368: a siloed tenant whose schema does not exist is REFUSED, never
	// served from public (Postgres accepts a missing schema on search_path).
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(siloed)), pool, func(context.Context, tenancy.Scope) error { return nil })
	if !errors.Is(err, tenancy.ErrSiloSchemaMissing) {
		t.Fatalf("siloed tenant with no schema = %v, want ErrSiloSchemaMissing", err)
	}
	// DPR-385: a schema that exists but lacks the tenant-owned tables is
	// refused too — the error names the tenant's OWN schema, which is the
	// routing this test pins.
	schema := "t_" + strings.ReplaceAll(siloed, "-", "")
	if _, err := pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS `+schema); err != nil {
		t.Fatalf("create the silo schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
		tenancy.SetSiloRequiredTables(nil)
	})
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(siloed)), pool, func(context.Context, tenancy.Scope) error { return nil })
	if !errors.Is(err, tenancy.ErrSiloSchemaMissing) || !strings.Contains(err.Error(), schema) || !strings.Contains(err.Error(), "lacks") {
		t.Fatalf("siloed tenant with an incomplete schema = %v, want ErrSiloSchemaMissing naming %s's missing tables", err, schema)
	}
	// With no table requirement installed, the routing itself is visible.
	tenancy.SetSiloRequiredTables(nil)
	if p := searchPath(siloed); !strings.HasPrefix(p, `"t_`) && !strings.HasPrefix(p, "t_") {
		t.Fatalf("siloed tenant must route to its own schema, search_path = %q", p)
	}
	if p := searchPath(tenancy.DefaultTenantID.String()); strings.Contains(p, "t_") {
		t.Fatalf("the pooled default tenant must stay on the public schema, search_path = %q", p)
	}

	// A data-plane config the serving process would reject is rejected here
	// too, before any row is written.
	if err := attachEETenancyRouter(&config.Config{DataPlanes: "broken"}, pool, log); err == nil {
		t.Fatal("a malformed PROBECTL_DATAPLANES must fail the one-shot command")
	}
}

// detachTenancyRouterAfter undoes attachEETenancyRouter when the test ends. It routes the
// databases, the bus, the objects and the metrics of the whole process, through a pool that
// the test closes: a later test would fail on it.
func detachTenancyRouterAfter(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		tenancy.SetRouter(nil)
		tenancy.SetSiloRequiredTables(nil)
		tenancy.SetQuarantine(tenancy.NewQuarantine())
		bus.SetNamespaceRouter(nil)
		objectstore.SetTenantRouter(nil)
		tsdb.SetTenantRouter(nil)
		promapi.SetUpstreamRouter(nil)
	})
}
