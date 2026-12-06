// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build isolation

package tenancy_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// A provider request is never allowed to query or mutate encrypted key
// material, hash-only credential locators, or the agent revocation deny-list.
// Such operations must go through narrow SECURITY DEFINER functions instead.
func TestProviderSensitiveTablesHaveNoRawGrantOrPolicy(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
		var appRaw bool
		if err := pool.QueryRow(ctx, `SELECT has_table_privilege('probectl_app', 'public.tenant_keys', $1)`, privilege).Scan(&appRaw); err != nil {
			t.Fatal(err)
		}
		if appRaw {
			t.Fatalf("request role retained raw %s on tenant keys", privilege)
		}
	}

	for _, table := range []string{
		"tenant_keys", "credential_locators", "agent_identity_revocations",
	} {
		t.Run(table, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+tenancy.ProviderRole); err != nil {
				t.Fatal(err)
			}
			for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
				var granted bool
				if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user, $1, $2)`,
					"public."+table, privilege).Scan(&granted); err != nil {
					t.Fatal(err)
				}
				if granted {
					t.Errorf("provider has raw %s on public.%s", privilege, table)
				}
			}
			var permissive int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_policies
				WHERE schemaname = 'public' AND tablename = $1
				  AND permissive = 'PERMISSIVE' AND 'probectl_provider' = ANY(roles)`, table).
				Scan(&permissive); err != nil {
				t.Fatal(err)
			}
			if permissive != 0 {
				t.Errorf("provider has %d permissive policies on public.%s", permissive, table)
			}
		})
	}
	for _, tc := range []struct {
		role, signature string
	}{
		{"probectl_provider", "public.probectl_list_managed_keks()"},
		{"probectl_provider", "public.probectl_cas_managed_kek(uuid,integer,bytea,bytea)"},
		{"probectl_app", "public.probectl_tenant_key_mode(uuid)"},
		{"probectl_app", "public.probectl_destroy_fenced_tenant_keys(uuid,timestamp with time zone,text)"},
		{"probectl_app", "public.probectl_erase_fenced_tenant_keys(uuid)"},
		{"probectl_key_rewrap", "public.probectl_erase_fenced_tenant_keys(uuid)"},
	} {
		t.Run(tc.role+"/"+tc.signature, func(t *testing.T) {
			var allowed bool
			if err := pool.QueryRow(ctx,
				`SELECT has_function_privilege($1, $2, 'EXECUTE')`, tc.role, tc.signature).
				Scan(&allowed); err != nil {
				t.Fatal(err)
			}
			if allowed {
				t.Fatalf("%s may execute %s", tc.role, tc.signature)
			}
		})
	}
}

func TestReplayEraserIsNotAnAppAuthority(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	var appUpdatesTenants, appExecutesTrigger, appAssumesEraser bool
	var owner string
	err := pool.QueryRow(ctx, `SELECT
		has_table_privilege('probectl_app', 'public.tenants', 'UPDATE'),
		has_function_privilege('probectl_app', 'public.probectl_erase_syslog_replays_on_fence()', 'EXECUTE'),
		pg_has_role('probectl_app', 'probectl_syslog_replay_eraser', 'SET'),
		pg_get_userbyid(p.proowner)
		FROM pg_proc p
		WHERE p.oid = 'public.probectl_erase_syslog_replays_on_fence()'::regprocedure`).
		Scan(&appUpdatesTenants, &appExecutesTrigger, &appAssumesEraser, &owner)
	if err != nil {
		t.Fatalf("inspect replay eraser role boundary: %v", err)
	}
	if appUpdatesTenants || appExecutesTrigger || appAssumesEraser || owner != "probectl_syslog_replay_eraser" {
		t.Fatalf("app can control replay eraser: tenants_update=%t trigger_execute=%t assume=%t owner=%q",
			appUpdatesTenants, appExecutesTrigger, appAssumesEraser, owner)
	}
	var canLogin, bypassRLS bool
	if err := pool.QueryRow(ctx,
		`SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname='probectl_syslog_replay_eraser'`,
	).Scan(&canLogin, &bypassRLS); err != nil || canLogin || bypassRLS {
		t.Fatalf("eraser role must be no-login and subject to RLS: login=%t bypass=%t err=%v",
			canLogin, bypassRLS, err)
	}
	for _, table := range []string{"results", "audit_events", "tenant_keys"} {
		var canRead, canDelete bool
		if err := pool.QueryRow(ctx, `SELECT
			has_table_privilege('probectl_syslog_replay_eraser', $1, 'SELECT'),
			has_table_privilege('probectl_syslog_replay_eraser', $1, 'DELETE')`,
			"public."+table).Scan(&canRead, &canDelete); err != nil || canRead || canDelete {
			t.Fatalf("eraser role can access unrelated %s: read=%t delete=%t err=%v",
				table, canRead, canDelete, err)
		}
	}
}

// The provider can erase only after the tenant is fenced. The separate rewrap
// role can see managed ciphertext and replace it only when the old bytes match.
// All fixtures roll back, including role changes and function mutations.
func TestSensitiveProviderFunctionsFenceAndRewrap(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	insertTenant := func(name string) string {
		t.Helper()
		var id string
		slug := fmt.Sprintf("sensitive-%s-%d", name, time.Now().UnixNano())
		if err := tx.QueryRow(ctx, `INSERT INTO public.tenants (slug, name) VALUES ($1, $1) RETURNING id::text`, slug).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b, byok := insertTenant("a"), insertTenant("b"), insertTenant("byok")
	for _, id := range []string{a, b} {
		if _, err := tx.Exec(ctx, `INSERT INTO public.tenant_keys
			(tenant_id, version, mode, state, wrapped_kek) VALUES ($1::uuid, 1, 'managed', 'active', $2)`, id, []byte("old")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.tenant_keys
		(tenant_id, version, mode, state, byok_ref) VALUES ($1::uuid, 1, 'byok', 'active', 'vault:secret/byok')`, byok); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a, b} {
		if _, err := tx.Exec(ctx, `INSERT INTO public.credential_locators
			(credential_kind, credential_id, token_hash, tenant_id)
			VALUES ('session', gen_random_uuid(), decode(md5($1), 'hex'), $2::uuid)`, id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.agent_identity_revocations
			(tenant_id, agent_id, spiffe_id, serial, not_after, revoked_at)
			VALUES ($1::uuid, 'agent', 'spiffe://test/agent', $2, now() + interval '1 day', now())`, id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.device_syslog_replay
			(tenant_id, source_name, nonce, signed_at)
			VALUES ($1::uuid, 'test-source', md5($1::text), now())`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_provider`); err != nil {
		t.Fatal(err)
	}
	var mode string
	if err := tx.QueryRow(ctx, `SELECT public.probectl_tenant_key_mode($1::uuid)`, a).Scan(&mode); err != nil || mode != "managed" {
		t.Fatalf("provider mode: %q, %v", mode, err)
	}
	// A failed definer call must not abort the fixture transaction.
	if _, err := tx.Exec(ctx, `SAVEPOINT before_fence`); err != nil {
		t.Fatal(err)
	}
	var n int64
	if err := tx.QueryRow(ctx, `SELECT public.probectl_destroy_fenced_tenant_keys($1::uuid, now(), 'test')`, a).Scan(&n); err == nil {
		t.Fatal("active tenant key destruction accepted")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT before_fence`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_app`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.probectl_erase_fenced_syslog_replays($1::uuid)`, a).Scan(&n); err != nil || n != 0 {
		t.Fatalf("legacy active-tenant replay shim must be inert: %d, %v", n, err)
	}
	if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.tenants SET status='offboarding', audit_write_fenced_at=now() WHERE id=$1::uuid`, a); err != nil {
		t.Fatal(err)
	}
	// The authorized provider fence must erase replay claims atomically; an
	// ordinary app connection must not choose a fenced sibling for deletion.
	var replayAfterFence int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.device_syslog_replay WHERE tenant_id=$1::uuid`, a).Scan(&replayAfterFence); err != nil || replayAfterFence != 0 {
		t.Fatalf("fence replay erasure: %d, %v", replayAfterFence, err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('probectl.tenant_id', $1, true)`, b); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.probectl_erase_fenced_syslog_replays($1::uuid)`, a).Scan(&n); err != nil || n != 0 {
		t.Fatalf("legacy app replay eraser with sibling scope must be inert: %d, %v", n, err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('probectl.tenant_id', '', true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_provider`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.probectl_destroy_fenced_tenant_keys($1::uuid, now(), 'test')`, a).Scan(&n); err != nil || n != 1 {
		t.Fatalf("fenced destroy: %d, %v", n, err)
	}
	for _, fn := range []string{"probectl_erase_fenced_tenant_keys", "probectl_erase_fenced_preauth_metadata"} {
		if err := tx.QueryRow(ctx, `SELECT public.`+fn+`($1::uuid)`, a).Scan(&n); err != nil || n < 1 {
			t.Fatalf("fenced %s: %d, %v", fn, n, err)
		}
	}
	if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"tenant_keys": 0, "credential_locators": 0, "agent_identity_revocations": 0, "device_syslog_replay": 0} {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.`+table+` WHERE tenant_id=$1::uuid`, a).Scan(&count); err != nil || count != want {
			t.Fatalf("erased %s count: %d, %v", table, count, err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.`+table+` WHERE tenant_id=$1::uuid`, b).Scan(&count); err != nil || count != 1 {
			t.Fatalf("sibling %s count: %d, %v", table, count, err)
		}
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE probectl_key_rewrap`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `SELECT tenant_id::text, wrapped_kek FROM public.probectl_list_managed_keks()`)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for rows.Next() {
		var id string
		var wrapped []byte
		if err := rows.Scan(&id, &wrapped); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	var foundB bool
	for _, id := range seen {
		if id == a || id == byok {
			t.Fatalf("rewrap inventory exposed erased or BYOK tenant %s", id)
		}
		foundB = foundB || id == b
	}
	if !foundB {
		t.Fatal("rewrap inventory omitted surviving managed tenant")
	}
	var swapped bool
	if err := tx.QueryRow(ctx, `SELECT public.probectl_cas_managed_kek($1::uuid, 1, $2, $3)`, b, []byte("old"), []byte("new")).Scan(&swapped); err != nil || !swapped {
		t.Fatalf("managed CAS: %v, %v", swapped, err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.probectl_cas_managed_kek($1::uuid, 1, $2, $3)`, b, []byte("old"), []byte("stale")).Scan(&swapped); err != nil || swapped {
		t.Fatalf("stale CAS: %v, %v", swapped, err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.probectl_cas_managed_kek($1::uuid, 1, $2, $3)`, byok, []byte("old"), []byte("bad")).Scan(&swapped); err != nil || swapped {
		t.Fatalf("BYOK CAS: %v, %v", swapped, err)
	}
}
