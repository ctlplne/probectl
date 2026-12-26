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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

func TestEnrollTokenProviderAuditFailureDoesNotMintToken(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()
	tenantcrypto.Reset()
	t.Cleanup(tenantcrypto.Reset)
	sealer, err := tenantcrypto.NewEnvelopeSealer("enroll-audit-test", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x35}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.SetPrimary(sealer)
	if _, err := db.Pool().Exec(ctx, `DELETE FROM agent_ca`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Pool().Exec(context.Background(), `DELETE FROM agent_ca`) })
	if _, err := enroll.InitCAFor(ctx, db.Pool(), 1); err != nil {
		t.Fatal(err)
	}
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("enroll-audit-failure-%d", time.Now().UnixNano()), "Enrollment audit failure")
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("enroll-audit-other-%d", time.Now().UnixNano()), "Enrollment audit other")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.NewEnrollTokens(db.Pool()).Create(ctx, other.ID, "", "unaffected", "test", []byte(fmt.Sprintf("enroll-other-%d", time.Now().UnixNano())), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE OR REPLACE FUNCTION public.enroll_provider_audit_failure_test() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.action = 'agent.enroll_token_minted' AND NEW.data->>'name' = 'enroll-provider-failure' THEN
				RAISE EXCEPTION 'injected provider audit failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `CREATE TRIGGER enroll_provider_audit_failure_test BEFORE INSERT ON public.provider_audit_events
		FOR EACH ROW EXECUTE FUNCTION public.enroll_provider_audit_failure_test()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DROP TRIGGER IF EXISTS enroll_provider_audit_failure_test ON public.provider_audit_events`)
		_, _ = db.Pool().Exec(context.Background(), `DROP FUNCTION IF EXISTS public.enroll_provider_audit_failure_test()`)
	})
	if err := runEnrollToken(ctx, &config.Config{}, db, []string{"--tenant", tn.ID, "--name", "enroll-provider-failure"}); err == nil {
		t.Fatal("expected injected provider audit failure")
	}
	var tokens, locators, tenantReceipts, otherTokens int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM agent_enroll_tokens WHERE tenant_id = $1::uuid AND name = 'enroll-provider-failure'`, tn.ID).Scan(&tokens); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM credential_locators WHERE tenant_id = $1::uuid AND credential_kind = 'agent_enroll'`, tn.ID).Scan(&locators); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'agent.enroll_token_minted'`, tn.ID).Scan(&tenantReceipts); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM agent_enroll_tokens WHERE tenant_id = $1::uuid AND name = 'unaffected'`, other.ID).Scan(&otherTokens); err != nil {
		t.Fatal(err)
	}
	if tokens != 0 || locators != 0 || tenantReceipts != 0 || otherTokens != 1 {
		t.Fatalf("provider audit failure: tokens=%d locators=%d tenant_receipts=%d other_tenant_tokens=%d", tokens, locators, tenantReceipts, otherTokens)
	}
	if _, err := db.Pool().Exec(ctx, `DROP TRIGGER enroll_provider_audit_failure_test ON public.provider_audit_events`); err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	mintErr := runEnrollToken(ctx, &config.Config{}, db, []string{"--tenant", tn.ID, "--name", "enroll-provider-failure"})
	_ = w.Close()
	os.Stdout = oldStdout
	output, _ := io.ReadAll(r)
	_ = r.Close()
	if mintErr != nil {
		t.Fatalf("successful mint after audit recovery: %v", mintErr)
	}
	if !strings.Contains(string(output), "pjt_") {
		t.Fatal("successful mint did not display the one-time token")
	}
	var providerReceipts int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM provider_audit_events
		WHERE action = 'agent.enroll_token_minted' AND data->>'tenant_id' = $1 AND data->>'name' = 'enroll-provider-failure'`, tn.ID).Scan(&providerReceipts); err != nil {
		t.Fatal(err)
	}
	if providerReceipts != 1 {
		t.Fatalf("successful mint provider receipts = %d, want one", providerReceipts)
	}
}
