// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// TestKeyedPseudonymsStayInTheirTenant (FX-48, F34): two tenants choose the
// hash strategy through the self-service route. Each gets its own random key,
// stored sealed and readable only in its own scope; the same address masks to
// a different token in each tenant, and to the same token across policy edits
// and an envelope key rotation. Choices that would weaken masking are refused.
func TestKeyedPseudonymsStayInTheirTenant(t *testing.T) {
	ctx := context.Background()
	oldKEK := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, 32))
	newKEK := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x52}, 32))
	sealer, err := tenantcrypto.NewEnvelopeKeyringSealer("pseudonym-old", oldKEK, nil)
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.Reset()
	tenantcrypto.SetPrimary(sealer)
	t.Cleanup(tenantcrypto.Reset)

	srv, db := setupAPIServerWithLatest(t, nil)
	srv.WithGovernance(govern.NewPolicyStore(db.Pool()))
	h := srv.Handler()
	a, b := freshTenant(t, db, "pseudonym-a"), freshTenant(t, db, "pseudonym-b")
	t.Cleanup(func() {
		if _, err := db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, []string{a, b}); err != nil {
			t.Errorf("remove pseudonym tenants: %v", err)
		}
	})

	for _, refused := range []map[string]string{{"pii": "none"}, {"restricted": "hash"}, {"pii": "sha256"}} {
		if rec := apiReq(t, h, http.MethodPut, "/v1/governance/policy", a,
			map[string]any{"redact_from": "pii", "strategies": refused}); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("strategies %v accepted: %d %s", refused, rec.Code, rec.Body)
		}
	}
	choose := func(tenant string, forced bool) {
		t.Helper()
		rec := apiReq(t, h, http.MethodPut, "/v1/governance/policy", tenant, map[string]any{
			"redact_from": "pii", "redact_export": forced, "strategies": map[string]string{"pii": "hash"},
		})
		var view struct {
			Strategies map[string]string `json:"strategies"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &view) != nil || view.Strategies["pii"] != "hash" {
			t.Fatalf("choose keyed pseudonyms: %d %s", rec.Code, rec.Body)
		}
	}
	choose(a, true)
	choose(b, true)

	sealedKey := func(tenant string) string {
		t.Helper()
		var sealed string
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT pseudonym_key FROM tenant_governance WHERE tenant_id = $1`, tenant).Scan(&sealed)
		}); err != nil {
			t.Fatalf("read the pseudonym key in its own tenant: %v", err)
		}
		return sealed
	}
	keyA, keyB := sealedKey(a), sealedKey(b)
	if !strings.HasPrefix(keyA, "dv1:") || !strings.HasPrefix(keyB, "dv1:") || keyA == keyB {
		t.Fatalf("each tenant needs its own sealed key: %.12s… %.12s…", keyA, keyB)
	}
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(b)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		var leaked string
		return sc.Q.QueryRow(ctx, `SELECT pseudonym_key FROM tenant_governance WHERE tenant_id = $1`, a).Scan(&leaked)
	})
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("tenant B's scope reached tenant A's key row: %v", err)
	}

	// The masking policy as the export path reads it: stored policy plus key.
	masked := func(tenant string) string {
		t.Helper()
		var pol govern.Policy
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			if pol, _, err = govern.ScanPolicy(sc.Q.QueryRow(ctx,
				`SELECT `+govern.PolicyColumns+` FROM tenant_governance WHERE tenant_id = $1`, tenant)); err != nil {
				return err
			}
			pol, err = govern.AttachPseudonymKeyTx(ctx, sc.Q, tenant, pol)
			return err
		}); err != nil {
			t.Fatalf("read the masking policy: %v", err)
		}
		line := govern.RedactJSONL(pol, []byte(`{"src_ip":"192.0.2.44","note":"ops@example.com"}`+"\n"))
		var row map[string]string
		if err := json.Unmarshal(bytes.TrimSpace(line), &row); err != nil {
			t.Fatalf("masked line is not JSON: %s", line)
		}
		if strings.Contains(string(line), "192.0.2.44") || strings.Contains(string(line), "ops@") ||
			!strings.HasPrefix(row["src_ip"], "hmac:") {
			t.Fatalf("the export line was not keyed-pseudonymized: %s", line)
		}
		return row["src_ip"]
	}
	tokenA, tokenB := masked(a), masked(b)
	if tokenA == tokenB {
		t.Fatal("two tenants share a token for the same address")
	}
	choose(a, false) // a later edit keeps the key, and so the token
	if sealedKey(a) != keyA || masked(a) != tokenA {
		t.Fatal("a policy edit replaced the tenant's key")
	}
	recorded := false
	for _, ev := range listAudit(t, h, a) {
		if ev.Action == governancePolicyAuditAction {
			if strategies, _ := ev.Data["strategies"].(map[string]any); strategies["pii"] == "hash" {
				recorded = true
			}
		}
	}
	if !recorded {
		t.Fatal("the tenant's audit chain does not record the strategy it chose")
	}

	// Rotating the deployment envelope re-seals both keys; tokens survive.
	rotated, err := tenantcrypto.NewEnvelopeKeyringSealer("pseudonym-new", newKEK, map[string]string{"pseudonym-old": oldKEK})
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.SetPrimary(rotated)
	stats, err := store.RewrapEnvelopePseudonymKeys(ctx, db.Pool(), "pseudonym-new", "pseudonym-old", false, false)
	if err != nil || stats.Rewrapped != 2 {
		t.Fatalf("rewrap: %+v, %v", stats, err)
	}
	check, err := store.RewrapEnvelopePseudonymKeys(ctx, db.Pool(), "pseudonym-new", "pseudonym-old", true, true)
	if err != nil || check.Matched != 0 {
		t.Fatalf("a key still carries the retired envelope key: %+v, %v", check, err)
	}
	for tenant, token := range map[string]string{a: tokenA, b: tokenB} {
		if id, _ := tenantcrypto.DeploymentEnvelopeKeyID(sealedKey(tenant)); id != "pseudonym-new" {
			t.Fatalf("tenant %s key is sealed under %q", tenant, id)
		}
		if masked(tenant) != token {
			t.Fatal("the rotation changed a tenant's tokens")
		}
	}
}
