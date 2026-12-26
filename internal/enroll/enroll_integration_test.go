// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

// Sprint 11 acceptance (ADR docs/adr/agent-enrollment.md): enrollment
// happy-path, token replay rejection, wrong-tenant impossibility, rotation —
// against real Postgres (the CI integration job provides it; skips locally).
package enroll_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/agent"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/enroll"
	"github.com/ctlplne/probectl/internal/pipeline"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/migrate"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
	"github.com/ctlplne/probectl/internal/testsupport"
	"github.com/ctlplne/probectl/internal/usage"
	"github.com/ctlplne/probectl/migrations"
)

func dsn() string {
	if v := os.Getenv("PROBECTL_DATABASE_URL"); v != "" {
		return v
	}
	return "postgres://probectl@localhost:5432/postgres?sslmode=disable" // dev-only fallback (CI sets TLS, OPS-010)
}

func setup(ctx context.Context, t *testing.T) (*pgxpool.Pool, *enroll.Service, string) {
	t.Helper()
	pool, err := pgxpool.New(ctx, dsn())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		// WIRE-005: in CI (PROBECTL_TEST_REQUIRE_SERVICES=1) a missing Postgres
		// is a RED build — the enroll-replay / wrong-tenant / rotation defenses
		// MUST execute, not silently skip.
		testsupport.SkipOrFatal(t, "no database available: %v", err)
	}
	if _, err := migrate.New(migrations.FS, nil).Apply(ctx, pool); err != nil {
		pool.Close()
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(pool.Close)

	// KEYS-003: agent-ca init refuses to persist the CA intermediate key as
	// plaintext, so configure a deployment envelope sealer first — exactly as a
	// real deployment does via PROBECTL_ENVELOPE_KEY/BYOK. Test-only KEK; mirrors
	// seal_test.go's success path. SetPrimary is process-global + idempotent.
	kek := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	sealer, err := tenantcrypto.NewEnvelopeSealer("test", kek)
	if err != nil {
		t.Fatalf("test envelope sealer: %v", err)
	}
	tenantcrypto.SetPrimary(sealer)

	// Init the hierarchy once per database (idempotent across test runs).
	if _, err := enroll.InitCAFor(ctx, pool, 1); err != nil && !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("init CA: %v", err)
	}
	svc, err := enroll.Load(ctx, pool, nil)
	if err != nil {
		t.Fatalf("load enrollment service: %v", err)
	}

	tn, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("enr-%d", time.Now().UnixNano()), "Enroll T")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	return pool, svc, tn.ID
}

// TestPublicBundleExportsRootAndIntermediate covers `agent-ca export`'s core:
// PublicBundle returns the public trust bundle (root + intermediate) WITHOUT
// unsealing the key, and equals the canonical Service.Bundle().
func TestPublicBundleExportsRootAndIntermediate(t *testing.T) {
	ctx := context.Background()
	pool, svc, _ := setup(ctx, t)

	bundle, err := enroll.PublicBundle(ctx, pool)
	if err != nil {
		t.Fatalf("public bundle: %v", err)
	}
	if n := strings.Count(string(bundle), "BEGIN CERTIFICATE"); n != 2 {
		t.Fatalf("public bundle must carry root + intermediate (2 certs), got %d", n)
	}
	if string(bundle) != string(svc.Bundle()) {
		t.Fatal("PublicBundle must equal Service.Bundle() (root + intermediate)")
	}
	if strings.Contains(string(bundle), "PRIVATE KEY") {
		t.Fatal("PublicBundle must never contain private key material")
	}
}

func TestEnrollHappyPathIssuesTenantBoundSVID(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)

	display, _, err := svc.MintToken(ctx, tenantID, "", "ci", "test", time.Hour)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	csr, _, err := crypto.CreateCSR("host-a")
	if err != nil {
		t.Fatal(err)
	}
	id, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr), Hostname: "host-a", Version: "v1"}, nil)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	// The SVID is bound to the TOKEN's tenant — SPIFFE id carries tenant+agent.
	if id.TenantID != tenantID {
		t.Fatalf("identity tenant = %s, want the token's %s", id.TenantID, tenantID)
	}
	wantPrefix := "spiffe://probectl/tenant/" + tenantID + "/agent/"
	if !strings.HasPrefix(id.SPIFFEID, wantPrefix) {
		t.Fatalf("spiffe id %q does not bind the tenant", id.SPIFFEID)
	}

	// Issuing an SVID proves identity, not liveness. The registry reservation must
	// remain non-operational until the holder opens the authenticated mTLS
	// transport and calls Register/Heartbeat.
	//
	// DPR-217: this assertion used to live at the END of the test, AFTER
	// binding.Verify — and Verify heartbeats the agent on purpose, because a
	// verified batch IS a bus collector's heartbeat (DPR-082,
	// internal/pipeline/tenantverify.go). So the test simulated a batch arriving
	// and then asserted that nothing had arrived, and it has been failing on CI
	// ever since. In production nothing calls Verify between enrollment and the
	// agent's first batch. Assert it where it belongs: immediately after
	// enrollment.
	assertAgentStatus(ctx, t, pool, tenantID, id.AgentID, "registered", true)

	// The Sprint 4 binding now vouches for the pair (a REAL, repo-issued identity).
	binding := pipeline.NewRegistryBinding(pool)
	if err := binding.Verify(ctx, tenantID, id.AgentID); err != nil {
		t.Fatalf("S4 binding must vouch for the enrolled agent: %v", err)
	}
	// And refuses the same agent under ANOTHER tenant (wrong-tenant rejection).
	other, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("enr-o-%d", time.Now().UnixNano()), "Other")
	if err != nil {
		t.Fatal(err)
	}
	if err := binding.Verify(ctx, other.ID, id.AgentID); err == nil {
		t.Fatal("S4 binding vouched for the agent under a foreign tenant")
	}

	// And now the other half of the same property, which was never asserted: a
	// verified batch DOES make the agent operational. Verify above is what the
	// ingest path calls, so by here the agent has been heartbeaten exactly once.
	assertAgentStatus(ctx, t, pool, tenantID, id.AgentID, "online", false)
}

// assertAgentStatus reads the agent through the tenant transaction and checks
// both the derived status and whether it has ever been seen. wantNeverSeen keeps
// the two apart: "registered" is also what a long-silent agent derives to, so the
// null last_seen_at is the part that proves nothing has ever connected.
func assertAgentStatus(
	ctx context.Context,
	t *testing.T,
	pool *pgxpool.Pool,
	tenantID, agentID, wantStatus string,
	wantNeverSeen bool,
) {
	t.Helper()
	var got *store.Agent
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, scope tenancy.Scope) error {
		var getErr error
		got, getErr = (store.Agents{}).Get(ctx, scope, agentID)
		return getErr
	})
	if err != nil {
		t.Fatalf("get agent %s: %v", agentID, err)
	}
	if got.Status != wantStatus {
		t.Fatalf("agent status = %q, want %q: %+v", got.Status, wantStatus, got)
	}
	if wantNeverSeen && got.LastSeenAt != nil {
		t.Fatalf("agent has never connected but carries last_seen_at %v: %+v", got.LastSeenAt, got)
	}
	if !wantNeverSeen && got.LastSeenAt == nil {
		t.Fatalf("agent should have been seen but last_seen_at is null: %+v", got)
	}
}

func TestEnrollTokenReplayRejected(t *testing.T) {
	ctx := context.Background()
	_, svc, tenantID := setup(ctx, t)

	display, _, err := svc.MintToken(ctx, tenantID, "", "", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr, _, _ := crypto.CreateCSR("host-b")
	if _, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr)}, nil); err != nil {
		t.Fatalf("first use: %v", err)
	}
	// REPLAY: the same token a second time must be refused, uninformatively.
	csr2, _, _ := crypto.CreateCSR("host-c")
	if _, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr2)}, nil); err == nil {
		t.Fatal("token replay was accepted (single-use violated)")
	}
	// Unknown/garbage tokens are equally refused.
	if _, err := svc.Enroll(ctx, enroll.Request{Token: "pjt_deadbeef", CSRPEM: string(csr2)}, nil); err == nil {
		t.Fatal("unknown token accepted")
	}
}

// The token, the identity and the audit record are saved together or not at
// all. An agent used to get a working identity even when its record was lost.
func TestNothingIsIssuedWithoutItsAuditRecord(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)
	auditDown := errors.New("audit stream is down")
	refuse := func(context.Context, tenancy.Scope, enroll.Issued) error { return auditDown }
	var recorded []enroll.Issued
	record := func(_ context.Context, sc tenancy.Scope, issued enroll.Issued) error {
		if sc.Tenant.String() != tenantID {
			t.Errorf("audited in tenant %s, want %s", sc.Tenant, tenantID)
		}
		recorded = append(recorded, issued)
		return nil
	}
	counts := func() (identities, agents int) {
		t.Helper()
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(ctx, `SELECT (SELECT count(*) FROM agent_identities), (SELECT count(*) FROM agents)`).Scan(&identities, &agents)
		})
		if err != nil {
			t.Fatal(err)
		}
		return identities, agents
	}
	mint := func() string {
		t.Helper()
		token, _, err := svc.MintToken(ctx, tenantID, "", "", "test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	csr, key, err := crypto.CreateCSR("host-audit")
	if err != nil {
		t.Fatal(err)
	}
	token := mint()
	req := enroll.Request{Token: token, CSRPEM: string(csr), Hostname: "host-audit"}
	if id, err := svc.Enroll(ctx, req, refuse); id != nil || !errors.Is(err, enroll.ErrAuditFailed) || !errors.Is(err, auditDown) {
		t.Fatalf("enroll without an audit record = (%v, %v)", id, err)
	}
	if identities, agents := counts(); identities != 0 || agents != 0 {
		t.Fatalf("a refused enrollment left %d identities and %d agents", identities, agents)
	}
	id, err := svc.Enroll(ctx, req, record) // the token was not used up
	if err != nil {
		t.Fatalf("enroll once the audit stream is back: %v", err)
	}
	if len(recorded) != 1 || recorded[0].Serial != id.Serial || recorded[0].SPIFFEID != id.SPIFFEID || recorded[0].AgentID != id.AgentID {
		t.Fatalf("recorded %+v for %+v", recorded, id)
	}

	csr2, _, err := crypto.CreateCSR("host-audit")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := crypto.ECDSASignPEM(key, csr2)
	if err != nil {
		t.Fatal(err)
	}
	rotation := enroll.RotateRequest{CertPEM: leafOnly(id.CertPEM), CSRPEM: string(csr2), ProofHex: fmt.Sprintf("%x", proof)}
	if _, err := svc.Rotate(ctx, rotation, refuse); !errors.Is(err, enroll.ErrAuditFailed) {
		t.Fatalf("rotate without an audit record = %v", err)
	}
	if identities, _ := counts(); identities != 1 {
		t.Fatalf("a refused rotation left %d identities, want the first one only", identities)
	}
	if _, err := svc.Rotate(ctx, rotation, record); err != nil { // the old identity still rotates
		t.Fatalf("rotate once the audit stream is back: %v", err)
	}

	for _, plane := range []string{"flow", "bmp"} {
		_, before := counts()
		token, csrPEM := mint(), ""
		if plane == "bmp" {
			csrPEM = string(csr)
		}
		if _, err := svc.RegisterCollectorForTenant(ctx, tenantID, token, plane+"-1", plane, csrPEM, refuse); !errors.Is(err, enroll.ErrAuditFailed) {
			t.Fatalf("%s collector without an audit record = %v", plane, err)
		}
		if _, after := counts(); after != before {
			t.Fatalf("a refused %s collector left %d agents, want %d", plane, after, before)
		}
		if _, err := svc.RegisterCollector(ctx, token, plane+"-1", plane, csrPEM, record); err != nil {
			t.Fatalf("%s collector once the audit stream is back: %v", plane, err)
		}
		if last := recorded[len(recorded)-1]; last.Plane != plane || (last.Serial != "") != (plane == "bmp") {
			t.Fatalf("%s collector recorded as %+v", plane, last)
		}
	}
}

func TestMintTokenLifetimeIsBoundedAtStorage(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)
	for _, tc := range []struct {
		name string
		ttl  time.Duration
		want time.Duration
		bad  bool
	}{
		{name: "zero selects default", ttl: 0, want: enroll.DefaultTokenTTL},
		{name: "negative selects default", ttl: -time.Second, want: enroll.DefaultTokenTTL},
		{name: "maximum accepted", ttl: 24 * time.Hour, want: 24 * time.Hour},
		{name: "over maximum refused", ttl: 24*time.Hour + time.Second, bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := time.Now()
			_, id, err := svc.MintToken(ctx, tenantID, "", tc.name, "test", tc.ttl)
			if tc.bad {
				if !errors.Is(err, enroll.ErrTokenTTLTooLong) {
					t.Fatalf("overlong lifetime result = %v, want refusal before storage", err)
				}
				var rows int
				if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
					return sc.Q.QueryRow(ctx, `SELECT count(*) FROM agent_enroll_tokens WHERE name = $1`, tc.name).Scan(&rows)
				}); err != nil {
					t.Fatal(err)
				}
				if rows != 0 {
					t.Fatalf("oversized lifetime left %d tenant token row(s)", rows)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var expiresAt time.Time
			if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
				return sc.Q.QueryRow(ctx, `SELECT expires_at FROM agent_enroll_tokens WHERE id = $1`, id).Scan(&expiresAt)
			}); err != nil {
				t.Fatal(err)
			}
			if expiresAt.Before(started.Add(tc.want-time.Second)) || expiresAt.After(time.Now().Add(tc.want+time.Second)) {
				t.Fatalf("stored token expires at %s, want duration %s", expiresAt, tc.want)
			}
		})
	}
}

// TestEnrollTokenRevokeBlocksRedeem is the regression test for the
// revoke-enroll-token surface: voiding an unredeemed token must make
// redemption fail, the outcome must be reported truthfully (true only when a
// row actually changed), and a second revoke must report false.
func TestEnrollTokenRevokeBlocksRedeem(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)

	display, tokenID, err := svc.MintToken(ctx, tenantID, "", "", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := store.NewEnrollTokens(pool).Revoke(ctx, tokenID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !revoked {
		t.Fatal("revoke reported false for a fresh unredeemed token")
	}
	csr, _, _ := crypto.CreateCSR("host-revoked")
	if _, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr)}, nil); err == nil {
		t.Fatal("revoked token was redeemed (revocation not enforced)")
	}
	// Idempotence honesty: a second revoke changed nothing and says so.
	if again, err := store.NewEnrollTokens(pool).Revoke(ctx, tokenID); err != nil || again {
		t.Fatalf("second revoke = (%v, %v), want (false, nil)", again, err)
	}
}

func TestRotationKeepsIdentityAndRecordsNewSerial(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)
	_ = pool
	// agents.id is a uuid column; pin a unique v4 UUID (global PK).
	agentID := fmt.Sprintf("a7000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)

	display, _, err := svc.MintToken(ctx, tenantID, agentID, "", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr1, key1, _ := crypto.CreateCSR("host-r")
	first, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr1)}, nil)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	// Rotate: new key, proof signed by the CURRENT key.
	csr2, key2, _ := crypto.CreateCSR("host-r")
	proof, err := crypto.ECDSASignPEM(key1, csr2)
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.Rotate(ctx, enroll.RotateRequest{
		CertPEM: leafOnly(first.CertPEM), CSRPEM: string(csr2), ProofHex: fmt.Sprintf("%x", proof)}, nil)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if second.SPIFFEID != first.SPIFFEID || second.TenantID != first.TenantID || second.AgentID != first.AgentID {
		t.Fatalf("rotation changed identity: %+v -> %+v", first, second)
	}
	if second.Serial == first.Serial {
		t.Fatal("rotation did not issue a new serial")
	}
	// A signed rotation request is not a reusable enrollment credential.
	if replay, err := svc.Rotate(ctx, enroll.RotateRequest{
		CertPEM: leafOnly(first.CertPEM), CSRPEM: string(csr2), ProofHex: fmt.Sprintf("%x", proof),
	}, nil); err == nil {
		t.Fatalf("replayed rotation minted another serial %q", replay.Serial)
	}
	other, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("enr-isolation-%d", time.Now().UnixNano()), "Other")
	if err != nil {
		t.Fatal(err)
	}
	if used, err := store.NewAgentIdentities(pool).RotationUsed(ctx, other.ID, agentID, first.Serial); err != nil || used {
		t.Fatalf("other tenant saw rotation state: used=%v err=%v", used, err)
	}

	// Two concurrent requests with the next valid source must serialize at the
	// tenant-owned row, leaving exactly one successor.
	csrConcurrent, _, _ := crypto.CreateCSR("host-r")
	proofConcurrent, err := crypto.ECDSASignPEM(key2, csrConcurrent)
	if err != nil {
		t.Fatal(err)
	}
	concurrentRequest := enroll.RotateRequest{
		CertPEM: leafOnly(second.CertPEM), CSRPEM: string(csrConcurrent),
		ProofHex: fmt.Sprintf("%x", proofConcurrent),
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := svc.Rotate(ctx, concurrentRequest, nil); results <- err }()
	}
	successes, replays := 0, 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			successes++
		case errors.Is(err, enroll.ErrRotationUsed):
			replays++
		default:
			t.Fatalf("concurrent rotation failed unexpectedly: %v", err)
		}
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("concurrent rotations: successes=%d replays=%d, want 1 each", successes, replays)
	}

	// A FOREIGN cert (different hierarchy) must be refused.
	foreignCA, _ := crypto.GenerateRootCA("evil root", time.Hour)
	foreignInter, _ := foreignCA.IssueIntermediate("evil inter", time.Hour)
	fcsr, fkey, _ := crypto.CreateCSR("evil")
	fleaf, _, err := foreignInter.SignCSR(fcsr, "spiffe://probectl/tenant/"+tenantID+"/agent/"+agentID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fcsr2, _, _ := crypto.CreateCSR("evil2")
	fproof, _ := crypto.ECDSASignPEM(fkey, fcsr2)
	if _, err := svc.Rotate(ctx, enroll.RotateRequest{
		CertPEM: string(fleaf), CSRPEM: string(fcsr2), ProofHex: fmt.Sprintf("%x", fproof)}, nil); err == nil {
		t.Fatal("rotation accepted a certificate from a FOREIGN CA")
	}

	// A bad possession proof must be refused even with OUR cert.
	csr3, _, _ := crypto.CreateCSR("host-r")
	if _, err := svc.Rotate(ctx, enroll.RotateRequest{
		CertPEM: leafOnly(second.CertPEM), CSRPEM: string(csr3), ProofHex: "deadbeef"}, nil); err == nil {
		t.Fatal("rotation accepted a bad possession proof")
	}
}

// TestWrongTenantCannotBeRequested proves the configured tenant can only
// veto the token's authority. Rejected bootstrap leaves the token usable
// on the correct site and cannot write an agent identity in either tenant.
func TestWrongTenantCannotBeRequested(t *testing.T) {
	ctx := t.Context()
	pool, svc, tenantA := setup(ctx, t)
	tnB, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("enr-b-%d", time.Now().UnixNano()), "B")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req enroll.Request
		if r.Method != http.MethodPost || r.URL.Path != "/enroll/agent" || json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id, err := svc.Enroll(r.Context(), req, nil)
		if errors.Is(err, enroll.ErrInvalidToken) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err != nil {
			t.Error("test enrollment handler failed", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(id)
	}))
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []struct{ own, sibling string }{{tenantA, tnB.ID}, {tnB.ID, tenantA}} {
		display, _, err := svc.MintToken(ctx, tenant.own, "", "", "test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		options := agent.EnrollOptions{
			Server: server.URL, Token: display, ExpectedTenant: tenant.sibling,
			Dir: t.TempDir(), Hostname: "rmm-test", CAFile: caFile,
		}
		_, _, err = agent.Enroll(ctx, options)
		var denied *agent.EnrollStatusError
		if !errors.As(err, &denied) || denied.StatusCode != http.StatusUnauthorized {
			t.Fatal("the wrong tenant assertion was not refused before redemption", err)
		}
		if _, err := os.Stat(filepath.Join(options.Dir, agent.IdentityCertFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("the wrong site received a local certificate")
		}
		options.ExpectedTenant = tenant.own
		uri, _, err := agent.Enroll(ctx, options)
		if err != nil {
			t.Fatal("the original token was not usable on the correct site", err)
		}
		id, err := crypto.ParseSPIFFEID(uri)
		if err != nil || id.TenantID != tenant.own {
			t.Fatal("issued identity does not belong to the token tenant", err)
		}
		if present, err := agent.CheckExistingEnrollment(options.Dir, tenant.own); err != nil || !present {
			t.Fatal("the correct site could not reuse its existing identity", err)
		}
		if present, err := agent.CheckExistingEnrollment(options.Dir, tenant.sibling); err == nil || present {
			t.Fatal("the sibling site accepted the existing foreign identity")
		}
		for _, scope := range []string{tenant.own, tenant.sibling} {
			err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(scope)), pool, func(ctx context.Context, sc tenancy.Scope) error {
				record, err := (store.Agents{}).Get(ctx, sc, id.AgentID)
				if scope == tenant.own && (err != nil || record == nil) {
					return fmt.Errorf("issued agent missing from its own registry")
				}
				if scope == tenant.sibling && err == nil && record != nil {
					return fmt.Errorf("issued agent is visible in the sibling registry")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

// leafOnly strips the chain down to the first certificate block (Rotate
// parses the leaf; clients send the leaf).
func leafOnly(chainPEM string) string {
	const end = "-----END CERTIFICATE-----"
	i := strings.Index(chainPEM, end)
	if i < 0 {
		return chainPEM
	}
	return chainPEM[:i+len(end)] + "\n"
}

// Sprint 12 (WIRE-003): revocation persists, blocks re-enrollment AND
// rotation, and surfaces through ListRevoked (the boot/refresh feed).
func TestRevokeAgentPersistsAndBlocksReissuance(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)
	_ = pool
	// agents.id is a uuid column; pin a unique v4 UUID (global PK).
	agentID := fmt.Sprintf("a6000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)

	display, _, err := svc.MintToken(ctx, tenantID, agentID, "", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr1, key1, _ := crypto.CreateCSR("host-rev")
	id, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr1)}, nil)
	if err != nil {
		t.Fatal(err)
	}

	serials, spiffeID, err := svc.RevokeWithAudit(ctx, tenantID, agentID, "test", nil)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if len(serials) == 0 || spiffeID != id.SPIFFEID {
		t.Fatalf("revoke returned serials=%d spiffe=%s, want the issued identity", len(serials), spiffeID)
	}

	// The persisted feed contains the material (what boot/refresh installs).
	feedSerials, feedIDs, err := svc.ListRevoked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !containsStr(feedSerials, id.Serial) || !containsStr(feedIDs, id.SPIFFEID) {
		t.Fatalf("feed missing revoked material: serials=%v ids=%v", feedSerials, feedIDs)
	}

	// Rotation of the revoked identity refuses (no resurrection)...
	csr2, _, _ := crypto.CreateCSR("host-rev")
	proof, _ := crypto.ECDSASignPEM(key1, csr2)
	if _, err := svc.Rotate(ctx, enroll.RotateRequest{
		CertPEM: leafOnly(id.CertPEM), CSRPEM: string(csr2), ProofHex: fmt.Sprintf("%x", proof)}, nil); !errors.Is(err, enroll.ErrRevoked) {
		t.Fatalf("rotation of a revoked identity must refuse with ErrRevoked, got %v", err)
	}
	// ...and so does re-enrollment with a fresh token PINNED to the same id.
	display2, _, err := svc.MintToken(ctx, tenantID, agentID, "", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr3, _, _ := crypto.CreateCSR("host-rev")
	if _, err := svc.Enroll(ctx, enroll.Request{Token: display2, CSRPEM: string(csr3)}, nil); !errors.Is(err, enroll.ErrRevoked) {
		t.Fatalf("re-enrollment of a revoked identity must refuse with ErrRevoked, got %v", err)
	}
}

func TestBMPRouterEnrollIssueRotateRevokeTwoTenant(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantA := setup(ctx, t)
	tenantBRecord, err := store.NewTenants(pool).Create(
		ctx,
		fmt.Sprintf("bmp-b-%d", time.Now().UnixNano()),
		"BMP tenant B",
	)
	if err != nil {
		t.Fatal(err)
	}
	tenantB := tenantBRecord.ID
	routerA := fmt.Sprintf("b1000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)
	routerB := fmt.Sprintf("b2000000-0000-4000-8000-%012x", time.Now().UnixNano()&0xffffffffffff)

	tokenA, _, err := svc.MintToken(ctx, tenantA, routerA, "router-a", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrA, keyA, err := crypto.CreateCSR("router-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RegisterCollectorForTenant(
		ctx,
		tenantB,
		tokenA,
		"router-a",
		"bmp",
		string(csrA), nil,
	); !errors.Is(err, enroll.ErrInvalidToken) {
		t.Fatalf("tenant B consumed tenant A's BMP token: %v", err)
	}
	regA, err := svc.RegisterCollectorForTenant(
		ctx,
		tenantA,
		tokenA,
		"router-a",
		"bmp",
		string(csrA), nil,
	)
	if err != nil {
		t.Fatalf("register BMP router A: %v", err)
	}
	if regA.SVID == nil {
		t.Fatal("BMP registration returned no SVID")
	}
	wantA := crypto.BMPSPIFFEID(tenantA, routerA)
	if regA.Plane != "bmp" || regA.SVID.Plane != "bmp" ||
		regA.SVID.SPIFFEID != wantA || regA.SVID.AgentID != routerA {
		t.Fatalf("BMP registration = %+v, want tenant-bound bmp SVID %q", regA, wantA)
	}

	identities := store.NewAgentIdentities(pool)
	known, err := identities.KnownIssuedIdentity(
		ctx,
		tenantA,
		routerA,
		regA.SVID.SPIFFEID,
		regA.SVID.Serial,
	)
	if err != nil || !known {
		t.Fatalf("issued BMP identity not found in tenant A registry: known=%v err=%v", known, err)
	}
	knownInB, err := identities.KnownIssuedIdentity(
		ctx,
		tenantB,
		routerA,
		regA.SVID.SPIFFEID,
		regA.SVID.Serial,
	)
	if err != nil {
		t.Fatalf("tenant B lookup: %v", err)
	}
	if knownInB {
		t.Fatal("tenant A's BMP identity was visible as registry-issued in tenant B")
	}
	if knownWrongSerial, err := identities.KnownIssuedIdentity(
		ctx,
		tenantA,
		routerA,
		regA.SVID.SPIFFEID,
		"deadbeef",
	); err != nil || knownWrongSerial {
		t.Fatalf("unissued serial accepted: known=%v err=%v", knownWrongSerial, err)
	}

	csrA2, _, err := crypto.CreateCSR("router-a")
	if err != nil {
		t.Fatal(err)
	}
	proofA, err := crypto.ECDSASignPEM(keyA, csrA2)
	if err != nil {
		t.Fatal(err)
	}
	rotatedA, err := svc.Rotate(ctx, enroll.RotateRequest{
		CertPEM:  leafOnly(regA.SVID.CertPEM),
		CSRPEM:   string(csrA2),
		ProofHex: fmt.Sprintf("%x", proofA),
	}, nil)
	if err != nil {
		t.Fatalf("rotate BMP router A: %v", err)
	}
	if rotatedA.SPIFFEID != regA.SVID.SPIFFEID || rotatedA.Plane != "bmp" ||
		rotatedA.Serial == regA.SVID.Serial {
		t.Fatalf("BMP rotation changed identity or retained serial: first=%+v rotated=%+v", regA.SVID, rotatedA)
	}
	var rotatedFrom string
	err = tenancy.InTenant(
		tenancy.WithTenant(ctx, tenancy.ID(tenantA)),
		pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			return sc.Q.QueryRow(
				ctx,
				`SELECT COALESCE(rotated_from, '')
				   FROM agent_identities
				  WHERE tenant_id = $1
				    AND agent_id = $2
				    AND serial = $3`,
				tenantA,
				routerA,
				rotatedA.Serial,
			).Scan(&rotatedFrom)
		},
	)
	if err != nil {
		t.Fatalf("read BMP rotation provenance: %v", err)
	}
	if rotatedFrom != regA.SVID.Serial {
		t.Fatalf("rotated_from = %q, want %q", rotatedFrom, regA.SVID.Serial)
	}

	tokenB, _, err := svc.MintToken(ctx, tenantB, routerB, "router-b", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrB, _, err := crypto.CreateCSR("router-b")
	if err != nil {
		t.Fatal(err)
	}
	regB, err := svc.RegisterCollectorForTenant(
		ctx,
		tenantB,
		tokenB,
		"router-b",
		"bmp",
		string(csrB), nil,
	)
	if err != nil {
		t.Fatalf("register BMP router B: %v", err)
	}

	serials, spiffeID, err := svc.RevokeWithAudit(ctx, tenantA, routerA, "test", nil)
	if err != nil {
		t.Fatalf("revoke BMP router A: %v", err)
	}
	if spiffeID != regA.SVID.SPIFFEID ||
		(!containsStr(serials, regA.SVID.Serial) && !containsStr(serials, rotatedA.Serial)) {
		t.Fatalf("BMP revoke material = serials=%v spiffe=%q", serials, spiffeID)
	}
	revocations := crypto.NewRevocationList()
	revocations.RevokeID(spiffeID)
	for _, serial := range serials {
		revocations.RevokeSerial(serial)
	}
	if !revocations.IsRevoked(rotatedA.Serial, rotatedA.SPIFFEID) {
		t.Fatal("existing RevokeID/RevokeSerial path did not reject rotated BMP identity")
	}
	if revocations.IsRevoked(regB.SVID.Serial, regB.SVID.SPIFFEID) {
		t.Fatal("revoking tenant A's BMP router affected tenant B")
	}
	revokedB, err := identities.IsAgentRevoked(ctx, tenantB, routerB)
	if err != nil {
		t.Fatal(err)
	}
	if revokedB {
		t.Fatal("tenant B BMP identity was marked revoked by tenant A's revocation")
	}
}

func containsStr(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

type denyAgentQuota struct{ allow bool }

func (d denyAgentQuota) AllowCreate(_ context.Context, _ string, resource string) error {
	if d.allow || resource != usage.MeterAgents {
		return nil
	}
	return errors.New("agents quota exceeded (5/5)")
}

// DPR-081: a bus collector is a metered agent — registering one at the
// tenant's agent cap is refused with the quota error the gRPC path already
// raises, and admitted once the cap is lifted. DPR-356: every collector plane,
// including the ones that are issued a certificate (bmp, and ebpf with a CSR),
// because the bmp branch once issued its certificate without asking.
func TestCollectorRegistrationHonoursTheAgentQuota(t *testing.T) {
	ctx := context.Background()
	pool, svc, _ := setup(ctx, t)
	defer pool.Close()
	t.Cleanup(func() { usage.SetQuotaChecker(nil) })
	for _, tc := range []struct {
		plane   string
		withCSR bool
	}{
		{"flow", false}, {"bgp", false}, {"device", false}, {"endpoint", false},
		{"ebpf", false}, {"ebpf", true}, {"bmp", true},
	} {
		t.Run(fmt.Sprintf("%s/csr=%v", tc.plane, tc.withCSR), func(t *testing.T) {
			tn, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("quota-%s-%d", tc.plane, time.Now().UnixNano()), "quota")
			if err != nil {
				t.Fatal(err)
			}
			csr := ""
			if tc.withCSR {
				c, _, err := crypto.CreateCSR(tc.plane + "-1")
				if err != nil {
					t.Fatal(err)
				}
				csr = string(c)
			}
			usage.SetQuotaChecker(denyAgentQuota{})
			token, _, err := svc.MintToken(ctx, tn.ID, "", tc.plane+"-collector", "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RegisterCollectorForTenant(ctx, tn.ID, token, tc.plane+"-1", tc.plane, csr, nil); !errors.Is(err, enroll.ErrQuotaExceeded) {
				t.Fatalf("%s registration at the cap must be refused with ErrQuotaExceeded, got %v", tc.plane, err)
			}
			usage.SetQuotaChecker(denyAgentQuota{allow: true})
			token2, _, err := svc.MintToken(ctx, tn.ID, "", tc.plane+"-collector", "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			registered, err := svc.RegisterCollectorForTenant(ctx, tn.ID, token2, tc.plane+"-1", tc.plane, csr, nil)
			if err != nil {
				t.Fatalf("%s registration under the cap must succeed: %v", tc.plane, err)
			}
			// A collector that nobody has started yet has not been heard from. It used to count as online, and
			// five minutes later as offline, which raised an alert (DPR-1338).
			if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
				row, err := (store.Agents{}).Get(ctx, sc, registered.AgentID)
				if err == nil && (row.LastSeenAt != nil || row.Status == "online" || row.Status == "offline") {
					t.Errorf("a %s collector that never ran is %s, last heard from %v", tc.plane, row.Status, row.LastSeenAt)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCollectorPinnedRenewalAtQuotaKeepsTenantBoundary(t *testing.T) {
	ctx := context.Background()
	pool, svc, _ := setup(ctx, t)
	defer pool.Close()
	t.Cleanup(func() { usage.SetQuotaChecker(nil) })
	for _, tc := range []struct {
		plane   string
		withCSR bool
	}{
		{"flow", false}, {"bmp", true}, {"ebpf", true},
	} {
		t.Run(tc.plane, func(t *testing.T) {
			tenantA, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("renew-a-%s-%d", tc.plane, time.Now().UnixNano()), "quota")
			if err != nil {
				t.Fatal(err)
			}
			tenantB, err := store.NewTenants(pool).Create(ctx, fmt.Sprintf("renew-b-%s-%d", tc.plane, time.Now().UnixNano()), "quota")
			if err != nil {
				t.Fatal(err)
			}
			csr := ""
			if tc.withCSR {
				request, _, err := crypto.CreateCSR(tc.plane + "-renew")
				if err != nil {
					t.Fatal(err)
				}
				csr = string(request)
			}
			usage.SetQuotaChecker(denyAgentQuota{allow: true})
			initialToken, _, err := svc.MintToken(ctx, tenantA.ID, "", tc.plane+"-collector", "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			initial, err := svc.RegisterCollectorForTenant(ctx, tenantA.ID, initialToken, tc.plane+"-renew", tc.plane, csr, nil)
			if err != nil {
				t.Fatal(err)
			}
			usage.SetQuotaChecker(denyAgentQuota{})
			renewToken, _, err := svc.MintToken(ctx, tenantA.ID, initial.AgentID, tc.plane+"-renewal", "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			renewed, err := svc.RegisterCollectorForTenant(ctx, tenantA.ID, renewToken, tc.plane+"-renew", tc.plane, csr, nil)
			if err != nil || renewed.AgentID != initial.AgentID {
				t.Fatalf("same-tenant pinned renewal at cap = (%+v, %v)", renewed, err)
			}
			foreignToken, _, err := svc.MintToken(ctx, tenantB.ID, initial.AgentID, tc.plane+"-foreign", "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RegisterCollectorForTenant(ctx, tenantB.ID, foreignToken, tc.plane+"-foreign", tc.plane, csr, nil); !errors.Is(err, enroll.ErrQuotaExceeded) {
				t.Fatalf("foreign tenant pinned ID bypassed quota: %v", err)
			}
			for _, scope := range []struct {
				tenant string
				want   int
			}{{tenantA.ID, 1}, {tenantB.ID, 0}} {
				err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(scope.tenant)), pool,
					func(ctx context.Context, sc tenancy.Scope) error {
						var rows int
						if err := sc.Q.QueryRow(ctx, `SELECT count(*) FROM agents WHERE tenant_id=$1 AND id=$2`, scope.tenant, initial.AgentID).Scan(&rows); err != nil {
							return err
						}
						if rows != scope.want {
							t.Errorf("tenant %s sees %d pinned rows, want %d", scope.tenant, rows, scope.want)
						}
						return nil
					})
				if err != nil {
					t.Fatal(err)
				}
			}
			freshToken, _, err := svc.MintToken(ctx, tenantA.ID, "", tc.plane+"-fresh", "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RegisterCollectorForTenant(ctx, tenantA.ID, freshToken, tc.plane+"-fresh", tc.plane, csr, nil); !errors.Is(err, enroll.ErrQuotaExceeded) {
				t.Fatalf("new collector bypassed quota: %v", err)
			}
		})
	}
}

// DPR-194: the renewal a running control plane never noticed. This is the round
// trip the unit test cannot make: renew through the store, then ask a Service
// that was loaded BEFORE the renewal what its issuing window is. Before the fix
// it answered with the superseded certificate for the life of the process.
func TestRefreshAdoptsARenewedIntermediateWithoutAReload(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)

	_, before := svc.IssuingWindow()
	if before.IsZero() {
		t.Fatal("the loaded service must report an issuing window")
	}

	// Renewal must be signed by THIS deployment's root, and the root key is only
	// ever handed out by InitCA — setup() has already run it against this shared
	// database, so the key it returned is gone. Clear the hierarchy and mint a
	// fresh one rather than skipping: a skip here would mean the round trip this
	// test exists for never runs in CI, which is what
	// TestClickHouseIsolationMandatoryServicePolicy is there to prevent. This test
	// is declared last in the file and leaves a valid hierarchy behind, which is
	// the state every other test's setup() tolerates.
	if _, err := pool.Exec(ctx, `DELETE FROM agent_ca`); err != nil {
		t.Fatalf("clear agent CA for a fresh hierarchy: %v", err)
	}
	// An installation that nobody looks after gets an authority for as long as it may run:
	// with the usual year, all its agents would stop on one day.
	if _, err := enroll.InitCAFor(ctx, pool, 10); err != nil {
		t.Fatalf("init an agent CA for ten years: %v", err)
	}
	long, err := enroll.Load(ctx, pool, nil)
	if err != nil {
		t.Fatalf("load the ten-year hierarchy: %v", err)
	}
	if _, until := long.IssuingWindow(); time.Until(until) < 9*365*24*time.Hour {
		t.Fatalf("an authority for ten years issues until %s only", until)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM agent_ca`); err != nil {
		t.Fatalf("clear agent CA again: %v", err)
	}
	rootKey, err := enroll.InitCAFor(ctx, pool, 1)
	if err != nil {
		t.Fatalf("init a fresh agent CA: %v", err)
	}
	svc, err = enroll.Load(ctx, pool, nil)
	if err != nil {
		t.Fatalf("reload against the fresh hierarchy: %v", err)
	}
	_, before = svc.IssuingWindow()
	if changed, err := svc.Refresh(ctx); err != nil || changed {
		t.Fatalf("refresh with no renewal: changed=%v err=%v, want false/nil", changed, err)
	}

	notAfter, err := enroll.RenewIntermediate(ctx, pool, rootKey, 2*365*24*time.Hour)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if !notAfter.After(before) {
		t.Fatalf("the renewed intermediate must outlive the old one: %s vs %s", notAfter, before)
	}

	// The service was loaded before the renewal and has not been recreated.
	if _, stale := svc.IssuingWindow(); !stale.Equal(before) {
		t.Fatalf("the window changed without a refresh: %s", stale)
	}
	changed, err := svc.Refresh(ctx)
	if err != nil {
		t.Fatalf("refresh after renewal: %v", err)
	}
	if !changed {
		t.Fatal("a refresh after a renewal must report the intermediate changed")
	}
	_, after := svc.IssuingWindow()
	if !after.Equal(notAfter) {
		t.Errorf("after the refresh the window must be the NEW expiry; got %s, want %s", after, notAfter)
	}
	// The overlap has to survive the refresh, or the swap strands every agent
	// holding a leaf from the superseded intermediate.
	if n := bytes.Count(svc.Bundle(), []byte("BEGIN CERTIFICATE")); n != 3 {
		t.Errorf("bundle after refresh has %d certificates, want 3 (root + new + superseded)", n)
	}
	// And an agent can still enroll on the new chain.
	if _, _, err := svc.MintToken(ctx, tenantID, "00000000-0000-4000-8000-00000000f194", "post-renewal", "test", time.Hour); err != nil {
		t.Errorf("minting a join token after the refresh failed: %v", err)
	}
}

// TestEnrollSameHostnameDistinctAgentsBothSucceed proves CRY-09: two distinct
// agents enrolling from hosts that share a hostname both succeed (the default
// name is disambiguated) and end up with distinct registry names, instead of
// the second enrollment failing with an internal 500 on the (tenant,name)
// unique constraint.
func TestEnrollSameHostnameDistinctAgentsBothSucceed(t *testing.T) {
	ctx := context.Background()
	pool, svc, tenantID := setup(ctx, t)

	enrollOne := func(subject string) *enroll.Identity {
		t.Helper()
		display, _, err := svc.MintToken(ctx, tenantID, "", subject, "test", time.Hour)
		if err != nil {
			t.Fatalf("mint %s: %v", subject, err)
		}
		csr, _, err := crypto.CreateCSR("host-shared")
		if err != nil {
			t.Fatal(err)
		}
		id, err := svc.Enroll(ctx, enroll.Request{Token: display, CSRPEM: string(csr), Hostname: "host-shared", Version: "v1"}, nil)
		if err != nil {
			t.Fatalf("enroll %s from shared hostname: %v", subject, err)
		}
		return id
	}

	a := enrollOne("agent-one")
	b := enrollOne("agent-two")
	if a.AgentID == b.AgentID {
		t.Fatalf("distinct enrollments must get distinct agent ids, both %s", a.AgentID)
	}

	nameA := reservedAgentName(ctx, t, pool, tenantID, a.AgentID)
	nameB := reservedAgentName(ctx, t, pool, tenantID, b.AgentID)
	if nameA == "" || nameB == "" {
		t.Fatalf("both agents must be reserved: %q / %q", nameA, nameB)
	}
	if nameA == nameB {
		t.Fatalf("two agents on the same host must get distinct names (CRY-09), both %q", nameA)
	}
}

func reservedAgentName(ctx context.Context, t *testing.T, pool *pgxpool.Pool, tenantID, agentID string) string {
	t.Helper()
	var name string
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool, func(ctx context.Context, sc tenancy.Scope) error {
		a, e := (store.Agents{}).Get(ctx, sc, agentID)
		if e != nil {
			return e
		}
		name = a.Name
		return nil
	})
	if err != nil {
		t.Fatalf("get agent %s: %v", agentID, err)
	}
	return name
}
