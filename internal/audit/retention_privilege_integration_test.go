// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package audit

import (
	"context"
	"testing"
	"time"
)

// This is the database privilege regression for DRW-F250. The original
// rollback-only reproduction deleted tenant B's audit prefix while the caller
// was scoped to tenant A. Here the exact definer is unavailable to both
// request-serving roles, while a distinct maintenance session can assume it.
func TestAuditPruneDefinerOnlyMaintenanceRole(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	const sig = "public.probectl_prune_tenant_audit_prefix(uuid,bigint,timestamptz,text)"
	for _, role := range []string{"probectl_app", "probectl_provider"} {
		t.Run(role, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
				t.Fatal(err)
			}
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT has_function_privilege(current_user, $1, 'EXECUTE')`, sig).Scan(&allowed); err != nil {
				t.Fatal(err)
			}
			if allowed {
				t.Fatalf("%s may execute cross-tenant audit prefix delete", role)
			}
			if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,
				'public.provider_audit_events', 'DELETE')`).Scan(&allowed); err != nil {
				t.Fatal(err)
			}
			if allowed {
				t.Fatalf("%s may delete provider audit events", role)
			}
			if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user,
				'public.audit_retention_worker_status', 'INSERT')`).Scan(&allowed); err != nil {
				t.Fatal(err)
			}
			if allowed {
				t.Fatalf("%s may forge audit-maintenance heartbeat", role)
			}
		})
	}

	// Transactional impersonation tests the effective session_user membership
	// without creating a persistent test login or password. Rollback removes the
	// temporary role and all grants.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `CREATE ROLE probectl_qa_audit_maintenance NOLOGIN NOSUPERUSER NOBYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `GRANT probectl_app, probectl_provider, probectl_audit_pruner TO probectl_qa_audit_maintenance`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL SESSION AUTHORIZATION probectl_qa_audit_maintenance`); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"probectl_app", "probectl_provider", "probectl_audit_pruner"} {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
			t.Fatalf("maintenance session cannot assume %s: %v", role, err)
		}
	}
	var allowed bool
	if err := tx.QueryRow(ctx, `SELECT has_function_privilege(current_user, $1, 'EXECUTE')`, sig).Scan(&allowed); err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Fatal("maintenance pruner role cannot execute the controlled audit prefix delete")
	}
}

func TestAuditRetentionWorkerHeartbeatFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	if _, err := pool.Exec(ctx, `DELETE FROM public.audit_retention_worker_status`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM public.audit_retention_worker_status`); err != nil {
			t.Errorf("clean audit worker heartbeat: %v", err)
		}
	}()
	window, floor := 365*24*time.Hour, 30*24*time.Hour
	if err := RetentionWorkerHealthy(ctx, pool, window, floor, "clear", false); err == nil {
		t.Fatal("missing worker heartbeat was accepted")
	}
	if err := RecordRetentionWorkerSuccess(ctx, pool, window, floor, "clear", false); err != nil {
		t.Fatal(err)
	}
	if err := RetentionWorkerHealthy(ctx, pool, window, floor, "clear", false); err != nil {
		t.Fatalf("fresh matching worker heartbeat refused: %v", err)
	}
	if err := RetentionWorkerHealthy(ctx, pool, window+time.Hour, floor, "clear", false); err == nil {
		t.Fatal("retention window drift was accepted")
	}
	if err := RetentionWorkerHealthy(ctx, pool, window, floor, "pseudonymize", false); err == nil {
		t.Fatal("SIEM identity drift was accepted")
	}
	if _, err := pool.Exec(ctx, `UPDATE public.audit_retention_worker_status
		SET last_success_at = now() - interval '3 hours'`); err != nil {
		t.Fatal(err)
	}
	if err := RetentionWorkerHealthy(ctx, pool, window, floor, "clear", false); err == nil {
		t.Fatal("stale worker heartbeat was accepted")
	}
}
