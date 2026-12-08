// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build isolation

package tenancy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// TENANT-104: the boot self-check passes against a correctly-migrated database
// (probectl_app is non-super, non-bypassrls; every tenant table FORCEs RLS).
func TestAssertIsolationPosturePasses(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	if err := tenancy.AssertIsolationPosture(ctx, pool); err != nil {
		t.Fatalf("posture check must pass on a migrated DB: %v", err)
	}
}

// The app role is provably non-bypassrls + non-super (the migration's promise,
// verified through the same role the runtime assumes).
func TestAppRoleCannotBypassRLS(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		t.Fatalf("assume app role: %v", err)
	}
	var super, bypass bool
	if err := tx.QueryRow(ctx,
		`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypass); err != nil {
		t.Fatalf("read role: %v", err)
	}
	if super || bypass {
		t.Fatalf("app role must be non-super non-bypassrls, got super=%t bypass=%t", super, bypass)
	}
}

// TENANT-104: the check is not vacuous — if a tenant table loses FORCE RLS,
// the posture assertion FAILS (we toggle it inside a rolled-back tx so the
// database is never left weakened).
func TestAssertIsolationPostureCatchesUnforcedRLS(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	// Disable FORCE on one tenant table within a transaction, run the check on
	// that same connection, then roll back. Using a single dedicated conn keeps
	// the DDL visible to the check and the rollback total.
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "ALTER TABLE tests NO FORCE ROW LEVEL SECURITY"); err != nil {
		t.Fatalf("toggle force off: %v", err)
	}
	// Assume the app role within this SAME tx (reversible at rollback) and run
	// the real check core against this connection's view — it must reject the
	// unforced table. This proves the check is not vacuous.
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		t.Fatalf("assume app role: %v", err)
	}
	if err := tenancy.AssertPostureTx(ctx, tx); err == nil || !strings.Contains(err.Error(), "FORCE ROW LEVEL SECURITY") {
		t.Fatalf("posture check must reject an unforced tenant table, got %v", err)
	}
}

// TENANT-008: the boot self-check must also scan SILOED per-tenant schemas, not
// just public. We create a per-tenant schema with a tenant_id table whose RLS
// is ENABLED but NOT FORCED — the exact silo blind spot — and assert the
// posture check catches it and names the schema-qualified offender. All inside
// a rolled-back tx so the database is never left weakened.
func TestAssertIsolationPostureCoversSiloedSchema(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const schema = "t_isoposture"
	for _, ddl := range []string{
		`CREATE SCHEMA IF NOT EXISTS ` + schema,
		`CREATE TABLE ` + schema + `.probes (tenant_id uuid NOT NULL, name text)`,
		// RLS enabled but deliberately NOT forced — the silo blind spot.
		`ALTER TABLE ` + schema + `.probes ENABLE ROW LEVEL SECURITY`,
	} {
		if _, err := tx.Exec(ctx, ddl); err != nil {
			t.Fatalf("provision silo schema (%s): %v", ddl, err)
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		t.Fatalf("assume app role: %v", err)
	}
	err = tenancy.AssertPostureTx(ctx, tx)
	if err == nil {
		t.Fatal("posture check passed despite an unforced tenant table in a SILOED schema (TENANT-008 blind spot)")
	}
	if !strings.Contains(err.Error(), "FORCE ROW LEVEL SECURITY") || !strings.Contains(err.Error(), schema+".probes") {
		t.Fatalf("posture error must name the schema-qualified silo offender, got %v", err)
	}
}

// TENANT-6784d6c9: FORCE RLS is not sufficient for a physical silo. PostgreSQL
// ORs permissive policies, and a GUC-only policy accepts an A-labeled row in
// B's schema. Boot must require one exact schema-bound RESTRICTIVE guard on
// every canonical silo table.
func TestAssertIsolationPostureRejectsSiloSchemaGuardDrift(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	const (
		tenantID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
		schema   = "t_cccccccccccc4ccc8ccccccccccccccc"
		table    = schema + ".probes"
	)
	exact := `tenant_id = '` + tenantID + `'::uuid
		AND tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid`
	tests := []struct {
		name        string
		guardDDL    string
		wantFailure bool
	}{
		{
			name:        "missing restrictive guard",
			wantFailure: true,
		},
		{
			name: "guard is permissive",
			guardDDL: `CREATE POLICY tenant_schema_isolation ON ` + table + `
				AS PERMISSIVE FOR ALL TO PUBLIC
				USING (` + exact + `) WITH CHECK (` + exact + `)`,
			wantFailure: true,
		},
		{
			name: "guard binds wrong schema tenant",
			guardDDL: `CREATE POLICY tenant_schema_isolation ON ` + table + `
				AS RESTRICTIVE FOR ALL TO PUBLIC
				USING (
					tenant_id = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'::uuid
					AND tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid
				)
				WITH CHECK (
					tenant_id = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'::uuid
					AND tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid
				)`,
			wantFailure: true,
		},
		{
			name: "exact restrictive guard",
			guardDDL: `CREATE POLICY tenant_schema_isolation ON ` + table + `
				AS RESTRICTIVE FOR ALL TO PUBLIC
				USING (` + exact + `) WITH CHECK (` + exact + `)`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := pool.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Release()
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()

			for _, ddl := range []string{
				`CREATE SCHEMA ` + schema,
				`CREATE TABLE ` + table + ` (tenant_id uuid NOT NULL, name text)`,
				`ALTER TABLE ` + table + ` ENABLE ROW LEVEL SECURITY`,
				`ALTER TABLE ` + table + ` FORCE ROW LEVEL SECURITY`,
				`CREATE POLICY tenant_isolation ON ` + table + `
					FOR ALL TO PUBLIC
					USING (` + exact + `) WITH CHECK (` + exact + `)`,
			} {
				if _, err := tx.Exec(ctx, ddl); err != nil {
					t.Fatalf("prepare silo posture fixture (%s): %v", ddl, err)
				}
			}
			if tc.guardDDL != "" {
				if _, err := tx.Exec(ctx, tc.guardDDL); err != nil {
					t.Fatalf("install silo guard fixture: %v", err)
				}
			}
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
				t.Fatalf("assume app role: %v", err)
			}
			err = tenancy.AssertPostureTx(ctx, tx)
			if tc.wantFailure {
				if err == nil ||
					!strings.Contains(err.Error(), "schema tenant guards") ||
					!strings.Contains(err.Error(), table) {
					t.Fatalf("boot posture accepted %s: %v", tc.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("exact schema guard failed boot posture: %v", err)
			}
		})
	}
}

// TENANT-cff7c9e6: policy semantics are a storage boundary, not a keyword
// convention. These two valid PostgreSQL policies evade a lexical "contains
// tenant_id" check while exposing both tenant fixtures either when the GUC is
// unset or whenever any tenant is selected. Each mutation lives in a rolled-back
// transaction; the real boot posture must identify the policy and refuse start.
func TestAssertIsolationPostureRejectsAlternateFailOpenPolicies(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	fixture := seedPreTenantAuthFixture(ctx, t, pool)

	tests := []struct {
		name       string
		expression string
		tenantGUC  string
	}{
		{
			name:       "unset GUC coalesces to each row tenant",
			expression: `tenant_id = COALESCE(NULLIF(current_setting('probectl.tenant_id', true), '')::uuid, tenant_id)`,
		},
		{
			name:       "any set GUC enables row tautology",
			expression: `tenant_id = tenant_id AND current_setting('probectl.tenant_id', true) IS NOT NULL`,
			tenantGUC:  fixture.tenantA,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := pool.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Release()

			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()

			if _, err := tx.Exec(ctx, `DROP POLICY tenant_isolation ON mcp_tokens`); err != nil {
				t.Fatalf("drop strict policy: %v", err)
			}
			if _, err := tx.Exec(ctx,
				`CREATE POLICY tenant_isolation ON mcp_tokens
				   FOR ALL TO probectl_app
				   USING (`+tc.expression+`)
				   WITH CHECK (`+tc.expression+`)`); err != nil {
				t.Fatalf("install unsafe policy fixture: %v", err)
			}
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
				t.Fatalf("assume app role: %v", err)
			}
			if tc.tenantGUC != "" {
				if _, err := tx.Exec(ctx,
					`SELECT set_config('probectl.tenant_id', $1, true)`, tc.tenantGUC); err != nil {
					t.Fatalf("set tenant GUC: %v", err)
				}
			}

			// Prove this is not a cosmetic alternate spelling: the injected
			// policy exposes both tenants' token rows to one app-role query.
			var visible int
			if err := tx.QueryRow(ctx,
				`SELECT count(*) FROM mcp_tokens
				  WHERE tenant_id IN ($1::uuid, $2::uuid)`,
				fixture.tenantA, fixture.tenantB).Scan(&visible); err != nil {
				t.Fatalf("probe unsafe policy: %v", err)
			}
			if visible != 2 {
				t.Fatalf("unsafe policy fixture exposed %d tenant rows, want 2 to prove regression reachability", visible)
			}

			err = tenancy.AssertPostureTx(ctx, tx)
			if err == nil || !strings.Contains(err.Error(), "non-strict application policies") ||
				!strings.Contains(err.Error(), "mcp_tokens.tenant_isolation") {
				t.Fatalf("boot posture accepted fail-open two-tenant policy: %v", err)
			}
		})
	}
}

// TestAssertIsolationPostureCatchesUnconstrainedProviderRead plants the exact
// shape migration 0045 removed from audit_events and 0088 removed from agents
// — a provider-role SELECT policy with USING(true) on a tenant-owned table —
// and proves boot refuses it (Foundation-Loop S-1612260f). Without this the
// next provider query written against such a table would inherit a
// cross-tenant read that no test catches.
func TestAssertIsolationPostureCatchesUnconstrainedProviderRead(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`CREATE POLICY planted_provider_read ON agents FOR SELECT TO probectl_provider USING (true)`); err != nil {
		t.Fatalf("plant unconstrained provider policy: %v", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		t.Fatalf("assume app role: %v", err)
	}
	err = tenancy.AssertPostureTx(ctx, tx)
	if err == nil || !strings.Contains(err.Error(), "unconstrained cross-tenant read") {
		t.Fatalf("posture must refuse an unconstrained provider read policy, got %v", err)
	}
	if !strings.Contains(err.Error(), "agents.planted_provider_read") {
		t.Fatalf("posture must name the offending policy, got %v", err)
	}
}

// A provider policy can mention both tenant_id and the tenant GUC yet still
// authorize every row. Prove the read against two tenants inside a rolled-back
// transaction, then require boot posture to refuse that policy.
func TestAssertIsolationPostureRejectsTautologicalProviderRead(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var tenants [2]string
	for i, slug := range []string{"posture-provider-a", "posture-provider-b"} {
		if err := tx.QueryRow(ctx, `INSERT INTO tenants (slug, name) VALUES ($1, $1) RETURNING id`, slug).Scan(&tenants[i]); err != nil {
			t.Fatalf("seed tenant %d: %v", i, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agents (tenant_id, name) VALUES ($1::uuid, $2)`, tenants[i], slug); err != nil {
			t.Fatalf("seed agent %d: %v", i, err)
		}
	}
	if _, err := tx.Exec(ctx, `GRANT SELECT ON agents TO probectl_provider`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `CREATE POLICY planted_provider_tautology ON agents FOR SELECT TO probectl_provider
		USING (tenant_id = tenant_id AND current_setting('probectl.tenant_id', true) IS NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_provider`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('probectl.tenant_id', $1, true)`, tenants[0]); err != nil {
		t.Fatal(err)
	}
	var visible int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM agents WHERE tenant_id IN ($1::uuid, $2::uuid)`, tenants[0], tenants[1]).Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if visible != 2 {
		t.Fatalf("planted provider policy exposed %d agent rows, want both tenants", visible)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_app`); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.AssertPostureTx(ctx, tx); err == nil || !strings.Contains(err.Error(), "agents.planted_provider_tautology") {
		t.Fatalf("boot posture accepted cross-tenant provider policy: %v", err)
	}
}

// And the sanctioned shape must PASS: a provider policy scoped by the tenant
// GUC (migration 0045's audit_events pattern) is least privilege, not a
// violation — otherwise the assertion would be unusable and get disabled.
func TestAssertIsolationPostureAcceptsGUCScopedProviderRead(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`CREATE POLICY planted_scoped_read ON agents FOR SELECT TO probectl_provider
		     USING (tenant_id = NULLIF(current_setting('probectl.tenant_id', true), '')::uuid)`); err != nil {
		t.Fatalf("plant scoped provider policy: %v", err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.AppRole); err != nil {
		t.Fatalf("assume app role: %v", err)
	}
	if err := tenancy.AssertPostureTx(ctx, tx); err != nil {
		t.Fatalf("a GUC-scoped provider policy is least privilege and must pass, got %v", err)
	}
}
