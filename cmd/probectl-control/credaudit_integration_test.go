// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// TestOneShotCredentialCommandsAreAudited is the AUD-09 regression. The one-shot
// probectl-control credential commands minted/revoked tokens with no audit
// record (only a slog line), while the equivalent API routes audited. Each such
// command must append exactly one tenant audit event carrying the token id
// (never the secret) plus a provider-stream event. This test covers scim-token,
// mcp-token, and revoke-enroll-token; fault tests below cover rollback.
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

	scimExpiry := time.Now().UTC().Add(90 * time.Minute).Truncate(time.Second)
	scimSecret := runCapture(t, func() error {
		return runSCIMToken(log, db, []string{"--tenant", tn.ID, "--name", "aud09-scim", "--expires-at", scimExpiry.Format(time.RFC3339)})
	})
	assertAudited(t, "directory.scim_token_create", scimSecret)
	var storedExpiry time.Time
	if err := db.Pool().QueryRow(ctx,
		`SELECT expires_at FROM scim_tokens WHERE tenant_id = $1::uuid AND name = 'aud09-scim'`, tn.ID,
	).Scan(&storedExpiry); err != nil || !storedExpiry.Equal(scimExpiry) {
		t.Fatalf("one-shot SCIM expiry=%s err=%v, want %s", storedExpiry, err, scimExpiry)
	}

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

func TestRevokeEnrollTokenProviderAuditFailureRollsBackBothTenants(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	owner, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("revoke-audit-owner-%d", time.Now().UnixNano()), "Revoke audit owner")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("revoke-audit-sibling-%d", time.Now().UnixNano()), "Revoke audit sibling")
	if err != nil {
		t.Fatal(err)
	}
	newToken := func(tenant, name string) string {
		t.Helper()
		id, err := store.NewEnrollTokens(db.Pool()).Create(ctx, tenant, "", name, "cli-test", []byte(fmt.Sprintf("%s-%d", name, time.Now().UnixNano())), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ownedID, siblingID := newToken(owner.ID, "revoke-audit-owned"), newToken(sibling.ID, "revoke-audit-sibling")
	if _, err := db.Pool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.revoke_enroll_provider_failure_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.action = 'agent.enroll_token_revoked' THEN
				RAISE EXCEPTION 'injected provider audit failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE TRIGGER revoke_enroll_provider_failure_test BEFORE INSERT ON public.provider_audit_events
		FOR EACH ROW EXECUTE FUNCTION public.revoke_enroll_provider_failure_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS revoke_enroll_provider_failure_test ON public.provider_audit_events`)
		_, _ = db.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS public.revoke_enroll_provider_failure_test()`)
	})
	if err := runRevokeEnrollToken(ctx, db, []string{"--id", ownedID}); err == nil {
		t.Fatal("expected injected provider audit failure")
	}
	var ownedRevoked, siblingRevoked bool
	for _, item := range []struct {
		tenant string
		id     string
		out    *bool
	}{{owner.ID, ownedID, &ownedRevoked}, {sibling.ID, siblingID, &siblingRevoked}} {
		if err := db.Pool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM agent_enroll_tokens WHERE tenant_id=$1::uuid AND id=$2::uuid`, item.tenant, item.id).Scan(item.out); err != nil {
			t.Fatal(err)
		}
	}
	var tenantReceipts, providerReceipts int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id=$1::uuid AND action='agent.enroll_token_revoked' AND target=$2`, owner.ID, ownedID).Scan(&tenantReceipts); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM provider_audit_events WHERE action='agent.enroll_token_revoked' AND target=$1`, ownedID).Scan(&providerReceipts); err != nil {
		t.Fatal(err)
	}
	if ownedRevoked || siblingRevoked || tenantReceipts != 0 || providerReceipts != 0 {
		t.Fatalf("failed provider audit left split state: owner_revoked=%t sibling_revoked=%t tenant_receipts=%d provider_receipts=%d", ownedRevoked, siblingRevoked, tenantReceipts, providerReceipts)
	}
}

func TestRevokeAgentProviderAuditFailureRollsBackBothTenants(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	tenantcrypto.Reset()
	t.Cleanup(tenantcrypto.Reset)
	sealer, err := tenantcrypto.NewEnvelopeSealer("revoke-agent-audit", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x43}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.SetPrimary(sealer)
	if _, err := enroll.InitCAFor(ctx, db.Pool(), 1); err != nil {
		t.Fatal(err)
	}
	owner, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("revoke-agent-owner-%d", time.Now().UnixNano()), "Revoke agent owner")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("revoke-agent-sibling-%d", time.Now().UnixNano()), "Revoke agent sibling")
	if err != nil {
		t.Fatal(err)
	}
	const agentID = "legacy-collector"
	serial := func(tenant string) string { return fmt.Sprintf("audit-%s-%d", tenant, time.Now().UnixNano()) }
	ownerSerial, siblingSerial := serial(owner.ID), serial(sibling.ID)
	identities := store.NewAgentIdentities(db.Pool())
	for _, item := range []struct{ tenant, serial string }{{owner.ID, ownerSerial}, {sibling.ID, siblingSerial}} {
		if err := identities.Record(ctx, item.tenant, agentID, "spiffe://audit/"+item.tenant+"/"+agentID, item.serial, time.Now().Add(time.Hour), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Pool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.revoke_agent_provider_failure_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.action = 'agent.revoked' THEN
				RAISE EXCEPTION 'injected agent provider audit failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE TRIGGER revoke_agent_provider_failure_test BEFORE INSERT ON public.provider_audit_events
		FOR EACH ROW EXECUTE FUNCTION public.revoke_agent_provider_failure_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS revoke_agent_provider_failure_test ON public.provider_audit_events`)
		_, _ = db.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS public.revoke_agent_provider_failure_test()`)
	})
	if err := runRevokeAgent(ctx, db, []string{"--tenant", owner.ID, "--agent", agentID}); err == nil {
		t.Fatal("expected injected provider audit failure")
	}
	for _, item := range []struct{ tenant, serial string }{{owner.ID, ownerSerial}, {sibling.ID, siblingSerial}} {
		var revoked bool
		if err := db.Pool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM agent_identities WHERE tenant_id=$1::uuid AND serial=$2`, item.tenant, item.serial).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if revoked {
			t.Fatalf("failed audit revoked identity %s", item.serial)
		}
	}
	var denylistRows, tenantReceipts, providerReceipts int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM agent_identity_revocations WHERE serial=$1`, ownerSerial).Scan(&denylistRows); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id=$1::uuid AND action='agent.revoked'`, owner.ID).Scan(&tenantReceipts); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM provider_audit_events WHERE action='agent.revoked' AND target=$1`, agentID).Scan(&providerReceipts); err != nil {
		t.Fatal(err)
	}
	if denylistRows != 0 || tenantReceipts != 0 || providerReceipts != 0 {
		t.Fatalf("failed audit left denylist=%d tenant_receipts=%d provider_receipts=%d", denylistRows, tenantReceipts, providerReceipts)
	}
}
