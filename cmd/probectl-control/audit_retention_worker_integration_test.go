// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration && !probectl_core

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/objectstore"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/migrations"
)

// The audit clean-up worker runs as the login the deployment provisions. That
// login reaches the audit streams of pooled and siloed tenants and nothing
// else, and the worker does its whole job with it.
func TestAuditRetentionWorkerNeedsOnlyItsOwnRole(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	admin := auditWorkerDatabase(t)
	worker := auditWorkerLogin(t, admin)
	t.Cleanup(func() {
		tenancy.SetRouter(nil)
		tenancy.SetSiloRequiredTables(nil)
	})

	cfg := auditMaintenanceConfig{wormDir: t.TempDir(), wormKeyFile: filepath.Join(t.TempDir(), "worm.pem"), window: time.Millisecond, siemIdentity: "clear"}
	priv, pub, _, err := audit.ResolveWormSigningKey("", cfg.wormKeyFile, true)
	if err == nil {
		err = audit.ConfigureTenantHeadAnchor(priv, pub) // as the control plane does at boot
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.ConfigureTenantHeadAnchor(nil, nil) })

	tenants := map[string]string{}
	for _, model := range []string{"pooled", "siloed"} {
		var id string
		if err := admin.QueryRow(ctx, `INSERT INTO tenants (slug, name, isolation_model, residency)
			VALUES ($1, $1, $1, '') RETURNING id::text`, model).Scan(&id); err != nil {
			t.Fatal(err)
		}
		tenants[model] = id
	}
	if err := provisionSilo(ctx, newSiloProvisioner, admin, tenants["siloed"], log); err != nil {
		t.Fatalf("provision the silo: %v", err)
	}
	if err := attachEETenancyRouter(&config.Config{}, admin, log); err != nil {
		t.Fatal(err)
	}
	inTenant := func(id string, fn func(context.Context, tenancy.Scope) error) {
		t.Helper()
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id)), admin, fn); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range tenants {
		inTenant(id, func(ctx context.Context, sc tenancy.Scope) error {
			for seq := range 3 {
				if _, err := audit.TenantAppend(ctx, sc, "seed", "seed.event", fmt.Sprint(seq), nil); err != nil {
					return err
				}
			}
			return (store.SIEMDelivery{}).Advance(ctx, sc, 3)
		})
	}
	for range 3 {
		if _, err := audit.ProviderAppend(ctx, admin, "seed", "seed.event", "provider", nil); err != nil {
			t.Fatal(err)
		}
	}
	objects, err := objectstore.NewFS(cfg.wormDir)
	if err != nil {
		t.Fatal(err)
	}
	export, err := audit.NewWormExporterPG(admin, objects, priv, pub, log)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := export.ExportOnce(ctx); err != nil || n != 3 {
		t.Fatalf("exported %d provider events, %v", n, err)
	}

	// Run the worker until its first heartbeat.
	run, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	run, err = prepareAuditMaintenance(run, worker, log)
	if err != nil {
		t.Fatalf("prepare the worker: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- runAuditRetention(run, cfg, worker, log) }()
	for healthy := false; !healthy; {
		select {
		case err := <-done:
			t.Fatalf("the worker stopped: %v", err)
		case <-time.After(50 * time.Millisecond):
			healthy = audit.RetentionWorkerHealthy(run, worker, cfg.window, cfg.floor, cfg.siemIdentity, false) == nil
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Fatalf("the worker did not stop cleanly: %v", err)
	}

	if err := attachEETenancyRouter(&config.Config{}, admin, log); err != nil {
		t.Fatal(err)
	}
	for model, id := range tenants {
		var kept string
		inTenant(id, func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT string_agg(seq || ' ' || action, ',' ORDER BY seq) FROM audit_events`).Scan(&kept)
		})
		if kept != "4 "+audit.RetentionPruneAction {
			t.Errorf("%s tenant keeps %q, want only the prune receipt", model, kept)
		}
	}
	var kept string
	if err := admin.QueryRow(ctx, `SELECT string_agg(seq || ' ' || action, ',' ORDER BY seq) FROM provider_audit_events`).Scan(&kept); err != nil || kept != "4 "+audit.RetentionPruneAction {
		t.Errorf("the provider stream keeps %q (%v), want only the prune receipt", kept, err)
	}

	assertAuditMaintenanceReach(t, admin, worker, "t_"+strings.ReplaceAll(tenants["siloed"], "-", ""))

	// An install provisioned before still starts, and is told what to take away.
	if _, err := admin.Exec(ctx, `GRANT probectl_app, probectl_provider TO probectl_audit_maintenance WITH INHERIT FALSE, SET TRUE`); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	if err := auditMaintenanceLoginPosture(tenancy.WithAuditMaintenance(ctx), worker, slog.New(slog.NewTextHandler(&said, nil))); err != nil || !strings.Contains(said.String(), "REVOKE probectl_app, probectl_provider") {
		t.Errorf("an older login = %v, said %q", err, said.String())
	}
}

// provisionSilo runs the shipped provisioner for a tenant with no ClickHouse
// plane. The types are inferred: only ee_attach.go may name the ee packages.
func provisionSilo[CH, Plane any, P interface {
	Provision(ctx context.Context, tenantID, residency string, model tenancy.IsolationModel) error
}](ctx context.Context, build func(context.Context, *config.Config, *pgxpool.Pool, CH, map[string]Plane, *slog.Logger) (P, error),
	pool *pgxpool.Pool, tenantID string, log *slog.Logger) error {
	var none CH
	p, err := build(ctx, &config.Config{}, pool, none, nil, log)
	if err != nil {
		return err
	}
	return p.Provision(ctx, tenantID, "", tenancy.IsolationSiloed)
}

// auditWorkerDatabase opens a migrated database of its own: the provider stream
// is shared by the whole deployment, so a prune must not meet another test's.
func auditWorkerDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(testsupport.PostgresDSN())
	if err != nil {
		t.Fatal(err)
	}
	server, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		testsupport.SkipOrFatal(t, "postgres unavailable: %v", err)
	}
	t.Cleanup(server.Close)
	if err := server.Ping(ctx); err != nil {
		testsupport.SkipOrFatal(t, "postgres unavailable: %v", err)
	}
	name := fmt.Sprintf("probectl_audit_worker_%d", time.Now().UnixNano())
	if _, err := server.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := server.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	cfg = cfg.Copy()
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

// auditWorkerLogin provisions the worker's login with the script the Compose
// deployment runs, and connects as it.
func auditWorkerLogin(t *testing.T, admin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	raw, err := os.ReadFile("../../deploy/compose/provision-audit-maintenance-login.sql")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), `DROP ROLE IF EXISTS probectl_audit_maintenance`); err != nil {
			t.Error(err)
		}
	})
	password := fmt.Sprintf("it-%d", time.Now().UnixNano())
	var stmt strings.Builder
	for line := range strings.Lines(strings.ReplaceAll(string(raw), ":'audit_password'", "'"+password+"'")) {
		if strings.HasPrefix(line, "--") || strings.HasPrefix(line, `\getenv`) {
			continue
		}
		query, generated := strings.CutSuffix(strings.TrimSpace(line), `\gexec`)
		stmt.WriteString(query + "\n")
		switch {
		case generated: // psql runs what the query returns
			rows, err := admin.Query(ctx, stmt.String())
			if err != nil {
				t.Fatal(err)
			}
			made, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			for _, sql := range made {
				if _, err := admin.Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
		case strings.HasSuffix(query, ";"):
			if _, err := admin.Exec(ctx, stmt.String()); err != nil {
				t.Fatalf("%s: %v", strings.ReplaceAll(stmt.String(), password, "…"), err)
			}
		default:
			continue
		}
		stmt.Reset()
	}
	cfg := admin.Config().Copy()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = "probectl_audit_maintenance", password
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("sign in as the provisioned login: %v", err)
	}
	return pool
}

// assertAuditMaintenanceReach holds the login's reach to a closed list.
func assertAuditMaintenanceReach(t *testing.T, admin, worker *pgxpool.Pool, siloSchema string) {
	t.Helper()
	ctx := context.Background()
	for _, role := range []string{tenancy.AppRole, tenancy.ProviderRole} {
		if _, err := worker.Exec(ctx, "SET ROLE "+role); err == nil {
			t.Errorf("the clean-up login can assume %s", role)
		}
	}
	rows, err := admin.Query(ctx, `
		SELECT c.relname || CASE n.nspname WHEN 'public' THEN '' ELSE ' in the silo' END || ': ' || concat_ws(',',
		         (SELECT string_agg(p, ',') FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) p WHERE has_table_privilege($1, c.oid, p)),
		         (SELECT 'columns ' || string_agg(a.attname, ',' ORDER BY a.attnum) FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
		            AND NOT a.attisdropped AND NOT has_table_privilege($1, c.oid, 'SELECT') AND has_column_privilege($1, c.oid, a.attnum, 'SELECT')))
		  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname IN ('public', $2) AND c.relkind IN ('r', 'p', 'v', 'm')
		   AND (has_any_column_privilege($1, c.oid, 'SELECT,INSERT,UPDATE') OR has_table_privilege($1, c.oid, 'DELETE,TRUNCATE'))`,
		tenancy.AuditMaintenanceRole, siloSchema)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"audit_events in the silo: SELECT,INSERT",
		"audit_events: SELECT,INSERT",
		"audit_retention_worker_status: SELECT,INSERT,UPDATE",
		"audit_stream_heads: SELECT",
		"ir_attribution_heads: SELECT",
		"ir_attribution_records in the silo: SELECT",
		"ir_attribution_records: SELECT",
		"ir_attribution_worm_coverage: SELECT",
		"ir_attribution_worm_coverage_head: SELECT",
		"provider_audit_events: SELECT,INSERT,DELETE",
		"provider_audit_stream_head: SELECT,INSERT,UPDATE",
		"siem_delivery in the silo: SELECT",
		"siem_delivery: SELECT",
		"tenant_retention: columns tenant_id,audit_retention_days",
		"tenants: columns id,status,isolation_model",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the clean-up role reaches\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
