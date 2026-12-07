// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestOneShotCredentialCommandsAreAudited is the AUD-09 regression. The one-shot
// probectl-control credential commands minted/revoked tokens with no audit
// record (only a slog line), while the equivalent API routes audited. Each such
// command must now append exactly one tenant audit event carrying the token id
// (never the secret) plus a provider-stream event. Covered here end-to-end:
// scim-token and mcp-token (the two with no agent-CA/global-state dependency);
// enroll-token, register-collector and revoke-agent route through the same
// auditCredentialOneShot helper.
func TestOneShotCredentialCommandsAreAudited(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("aud09-%d", time.Now().UnixNano()), "AUD-09")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	var userID string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		u, e := store.Users{}.Create(ctx, sc, fmt.Sprintf("aud09-%d@example.test", time.Now().UnixNano()), "AUD-09 User")
		if e == nil {
			userID = u.ID
		}
		return e
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}

	type auditRow struct{ action, target, actor, data string }
	tenantEvents := func(t *testing.T, action string) []auditRow {
		t.Helper()
		rows, err := db.Pool().Query(ctx,
			`SELECT action, target, actor, data::text FROM audit_events WHERE tenant_id = $1::uuid AND action = $2 ORDER BY seq`,
			tn.ID, action)
		if err != nil {
			t.Fatalf("query tenant audit events: %v", err)
		}
		defer rows.Close()
		var out []auditRow
		for rows.Next() {
			var a auditRow
			if err := rows.Scan(&a.action, &a.target, &a.actor, &a.data); err != nil {
				t.Fatalf("scan: %v", err)
			}
			out = append(out, a)
		}
		return out
	}
	providerCount := func(t *testing.T, action, target string) int {
		t.Helper()
		var n int
		if err := db.Pool().QueryRow(ctx,
			`SELECT count(*) FROM provider_audit_events WHERE action = $1 AND target = $2`, action, target).Scan(&n); err != nil {
			t.Fatalf("query provider audit events: %v", err)
		}
		return n
	}
	// runCapture redirects stdout so the once-shown secret is captured and can be
	// asserted absent from the audit record. The logger is already /dev/null.
	runCapture := func(t *testing.T, fn func() error) string {
		t.Helper()
		old := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe: %v", err)
		}
		os.Stdout = w
		runErr := fn()
		_ = w.Close()
		os.Stdout = old
		out, _ := io.ReadAll(r)
		if runErr != nil {
			t.Fatalf("command: %v", runErr)
		}
		return strings.TrimSpace(string(out))
	}

	assertAudited := func(t *testing.T, action, secret string) {
		t.Helper()
		ev := tenantEvents(t, action)
		if len(ev) != 1 {
			t.Fatalf("AUD-09: %s must produce exactly one tenant audit event, got %d", action, len(ev))
		}
		if ev[0].target == "" {
			t.Fatalf("AUD-09: %s audit event has no token id (target)", action)
		}
		if !strings.HasPrefix(ev[0].actor, "cli:") {
			t.Fatalf("AUD-09: %s audit actor = %q, want cli:<user>@<host>", action, ev[0].actor)
		}
		if secret != "" && (strings.Contains(ev[0].target, secret) || strings.Contains(ev[0].data, secret)) {
			t.Fatalf("AUD-09: %s leaked the secret into the audit event", action)
		}
		if n := providerCount(t, action, ev[0].target); n != 1 {
			t.Fatalf("AUD-09: %s must produce exactly one provider audit event for token %s, got %d", action, ev[0].target, n)
		}
	}

	scimSecret := runCapture(t, func() error {
		return runSCIMToken(log, db, []string{"--tenant", tn.ID, "--name", "aud09-scim"})
	})
	assertAudited(t, "directory.scim_token_create", scimSecret)

	mcpSecret := runCapture(t, func() error {
		return runMCPToken(log, db, []string{"--tenant", tn.ID, "--user", userID, "--name", "aud09-mcp"})
	})
	assertAudited(t, "mcp.token_create", mcpSecret)

	// revoke-enroll-token: a credential REVOCATION from the control host must be
	// audited too (AUD-09 reopen). The command takes only -id and resolves the
	// tenant from the token. Seed an unredeemed token directly (no agent CA
	// needed) so the test has no global-state dependency.
	tokHash := []byte(fmt.Sprintf("aud09-revoke-%d", time.Now().UnixNano()))
	tokID, err := store.NewEnrollTokens(db.Pool()).Create(ctx, tn.ID, "", "aud09-revoke", "cli-test", tokHash, time.Hour)
	if err != nil {
		t.Fatalf("seed enroll token: %v", err)
	}
	_ = runCapture(t, func() error { return runRevokeEnrollToken(ctx, db, []string{"--id", tokID}) })
	assertAudited(t, "agent.enroll_token_revoked", "")
}

// A failed audit write must never leave a live credential in storage. The
// disposable database trigger fails only this test's SCIM mint, then is removed.
func TestSCIMOneShotAuditFailureDoesNotMintToken(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("scim-audit-failure-%d", time.Now().UnixNano()), "SCIM audit failure")
	if err != nil {
		t.Fatal(err)
	}
	const name = "scim-audit-failure"
	if _, err := db.Pool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.scim_audit_failure_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.action = 'directory.scim_token_create' AND NEW.data->>'name' = 'scim-audit-failure' THEN
				RAISE EXCEPTION 'injected SCIM audit failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE TRIGGER scim_audit_failure_test BEFORE INSERT ON public.audit_events
		FOR EACH ROW EXECUTE FUNCTION public.scim_audit_failure_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS scim_audit_failure_test ON public.audit_events`)
		_, _ = db.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS public.scim_audit_failure_test()`)
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := runSCIMToken(log, db, []string{"--tenant", tn.ID, "--name", name}); err == nil {
		t.Fatal("expected injected audit failure")
	}
	var live int
	if err := db.Pool().QueryRow(ctx,
		`SELECT count(*) FROM scim_tokens WHERE tenant_id = $1::uuid AND name = $2 AND revoked_at IS NULL`,
		tn.ID, name).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 0 {
		t.Fatalf("audit failure left %d live SCIM tokens", live)
	}
}

func TestSCIMOneShotProviderAuditFailureRollsBackTenant(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("scim-provider-failure-%d", time.Now().UnixNano()), "SCIM provider failure")
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("scim-unaffected-%d", time.Now().UnixNano()), "SCIM unaffected")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.NewScimTokens(db.Pool()).Create(ctx, other.ID, "unaffected", []byte(fmt.Sprintf("scim-unaffected-hash-%d", time.Now().UnixNano()))); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.scim_provider_audit_failure_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.action = 'directory.scim_token_create' AND NEW.data->>'name' = 'scim-provider-failure' THEN
				RAISE EXCEPTION 'injected provider audit failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE TRIGGER scim_provider_audit_failure_test BEFORE INSERT ON public.provider_audit_events
		FOR EACH ROW EXECUTE FUNCTION public.scim_provider_audit_failure_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS scim_provider_audit_failure_test ON public.provider_audit_events`)
		_, _ = db.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS public.scim_provider_audit_failure_test()`)
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := runSCIMToken(log, db, []string{"--tenant", tn.ID, "--name", "scim-provider-failure"}); err == nil {
		t.Fatal("expected injected provider audit failure")
	}
	var tokens, locators, tenantReceipts, otherTokens int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM scim_tokens WHERE tenant_id = $1::uuid`, tn.ID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'directory.scim_token_create'`, tn.ID).Scan(&tenantReceipts); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM credential_locators WHERE tenant_id = $1::uuid AND credential_kind = 'scim'`, tn.ID).Scan(&locators); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM scim_tokens WHERE tenant_id = $1::uuid AND name = 'unaffected'`, other.ID).Scan(&otherTokens); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 || locators != 0 || tenantReceipts != 0 || otherTokens != 1 {
		t.Fatalf("provider audit failure: tokens=%d locators=%d tenant_receipts=%d other_tenant_tokens=%d", tokens, locators, tenantReceipts, otherTokens)
	}
}

func TestMCPOneShotProviderAuditFailureDoesNotMintToken(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("mcp-provider-failure-%d", time.Now().UnixNano()), "MCP provider failure")
	if err != nil {
		t.Fatal(err)
	}
	var userID string
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		u, createErr := store.Users{}.Create(ctx, sc, fmt.Sprintf("mcp-audit-failure-%d@example.test", time.Now().UnixNano()), "MCP audit failure")
		if createErr == nil {
			userID = u.ID
		}
		return createErr
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.mcp_provider_audit_failure_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.action = 'mcp.token_create' AND NEW.data->>'name' = 'mcp-provider-failure' THEN
				RAISE EXCEPTION 'injected provider audit failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE TRIGGER mcp_provider_audit_failure_test BEFORE INSERT ON public.provider_audit_events
		FOR EACH ROW EXECUTE FUNCTION public.mcp_provider_audit_failure_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS mcp_provider_audit_failure_test ON public.provider_audit_events`)
		_, _ = db.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS public.mcp_provider_audit_failure_test()`)
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := runMCPToken(log, db, []string{"--tenant", tn.ID, "--user", userID, "--name", "mcp-provider-failure"}); err == nil {
		t.Fatal("expected injected provider audit failure")
	}
	var tokens, locators, tenantReceipts int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM mcp_tokens WHERE tenant_id = $1::uuid AND name = 'mcp-provider-failure'`, tn.ID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'mcp.token_create'`, tn.ID).Scan(&tenantReceipts); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM credential_locators WHERE tenant_id = $1::uuid AND credential_kind = 'mcp'`, tn.ID).Scan(&locators); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 || locators != 0 || tenantReceipts != 0 {
		t.Fatalf("provider audit failure: tokens=%d locators=%d tenant_receipts=%d", tokens, locators, tenantReceipts)
	}
}
