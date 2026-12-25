// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// testLeafCA signs the fake control planes' leaves: enrollment installs a
// certificate only with the key it belongs to (R3), so the fakes sign the
// agent's CSR the way the real service does.
var testLeafCA = func() *crypto.CA {
	ca, err := crypto.GenerateCA("agent-test-leaf-ca", 24*time.Hour)
	if err != nil {
		panic(err)
	}
	return ca
}()

func testLeafFor(t *testing.T, csrPEM string) string {
	leaf, _, err := testLeafCA.SignCSR([]byte(csrPEM), "spiffe://probectl/tenant/t-1/agent/a-1", time.Hour)
	if err != nil {
		t.Errorf("fake control plane: sign CSR: %v", err)
		return ""
	}
	return string(leaf)
}

type existingManagedEnrollment struct{ material EnrollmentMaterial }

func (s existingManagedEnrollment) Lock() (func(), error) { return func() {}, nil }

func (s existingManagedEnrollment) Load() (EnrollmentMaterial, error) {
	copyOfMaterial := s.material
	copyOfMaterial.PrivateKey = bytes.Clone(s.material.PrivateKey)
	return copyOfMaterial, nil
}

func (existingManagedEnrollment) Save(EnrollmentMaterial) error {
	return errors.New("existing identity reached an unexpected save")
}

func TestManagedEnrollmentRechecksStoredControlPlaneTrust(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const agentID = "33333333-3333-4333-8333-333333333333"
	spiffeID := crypto.AgentSPIFFEID(tenant, agentID)
	cert, key, err := testLeafCA.IssueClientCert(agentID, spiffeID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Zeroize(key)
	foreignCA, err := crypto.GenerateCA("foreign control plane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stored := existingManagedEnrollment{EnrollmentMaterial{
		Certificate: cert, PrivateKey: key, IssuerCA: testLeafCA.CertPEM(), ServerCA: testLeafCA.CertPEM(),
	}}
	for _, tt := range []struct {
		name   string
		trust  []byte
		refuse bool
	}{
		{name: "recorded trust", trust: testLeafCA.CertPEM()},
		{name: "other deployment trust", trust: foreignCA.CertPEM(), refuse: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			directory := t.TempDir()
			bundle := filepath.Join(directory, "control-ca.pem")
			if err := os.WriteFile(bundle, tt.trust, 0o600); err != nil {
				t.Fatal(err)
			}
			got, _, err := Enroll(t.Context(), EnrollOptions{Server: "https://127.0.0.1:1", Token: "join-fixture",
				Dir: directory, CAFile: bundle, ExpectedTenant: tenant, Store: stored})
			if tt.refuse {
				if got != "" || err == nil || !strings.Contains(err.Error(), "differs from the enrolled device's control-plane trust") {
					t.Fatalf("expected a trust refusal before enrollment: %q, %v", got, err)
				}
			} else if err != nil || got != spiffeID {
				t.Fatalf("expected the existing identity: %q, %v", got, err)
			}
		})
	}
}

func csrOf(r *http.Request) string {
	var req map[string]string
	_ = json.NewDecoder(r.Body).Decode(&req)
	return req["csr_pem"]
}

// fakeControl serves a canned identity for /enroll/agent (no DB — the service
// itself is covered by the integration suite; THIS covers the client side).
func fakeControl(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["token"] != "pjt_good" {
			http.Error(w, "invalid enrollment token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cert_pem":  testLeafFor(t, req["csr_pem"]),
			"ca_bundle": "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n",
			"spiffe_id": "spiffe://probectl/tenant/t-1/agent/a-1",
			"tenant_id": "t-1", "agent_id": "a-1", "serial": "ab12",
			"not_after": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
		})
	}))
	t.Cleanup(srv.Close)
	pin := hex.EncodeToString(crypto.Hash(srv.Certificate().Raw))
	return srv, pin
}

// SEC posture: enrollment writes the identity dir 0600/0700 and the SPIFFE id
// comes back; the pin authenticates the server on first contact.
func TestEnrollWritesIdentityWithPin(t *testing.T) {
	srv, pin := fakeControl(t)
	dir := filepath.Join(t.TempDir(), "identity")

	spiffe, notAfter, err := Enroll(context.Background(), EnrollOptions{
		Server: srv.URL, Token: "pjt_good", Dir: dir, Hostname: "h1", CAPin: pin,
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if spiffe != "spiffe://probectl/tenant/t-1/agent/a-1" || time.Until(notAfter) < time.Hour {
		t.Fatalf("identity wrong: %s %s", spiffe, notAfter)
	}
	for _, f := range []string{IdentityCertFile, IdentityKeyFile, IdentityCAFile} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, want 0600", f, fi.Mode().Perm())
		}
	}
	// The key stayed local: it parses as a key and was never in the response.
	key, _ := os.ReadFile(filepath.Join(dir, IdentityKeyFile))
	if len(key) == 0 || string(key[:5]) != "-----" {
		t.Fatal("local key missing/garbled")
	}
	// DPR-021: the pinned server certificate is persisted as the server trust
	// the runtime verifies the gRPC listener with.
	serverCA, err := os.ReadFile(filepath.Join(dir, IdentityServerCAFile))
	if err != nil {
		t.Fatalf("server trust not persisted: %v", err)
	}
	block, _ := pem.Decode(serverCA)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, srv.Certificate().Raw) {
		t.Fatal("server-ca.pem must hold the certificate the pinned enrollment verified")
	}
}

// A trusted enrollment endpoint can still be a compromised reverse proxy.
// HTTP 307 preserves the POST body, so following it leaks a one-time token
// even when both TLS certificates chain to trusted roots.
func TestEnrollDoesNotForwardTokenOnTrustedHTTPSRedirect(t *testing.T) {
	var forwarded atomic.Bool
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["token"] == "pjt_redirect_secret" {
			forwarded.Store(true)
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer receiver.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, receiver.URL+"/capture", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	caFile := filepath.Join(t.TempDir(), "trusted.pem")
	trusted := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.Certificate().Raw})...)
	if err := os.WriteFile(caFile, trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Enroll(t.Context(), EnrollOptions{
		Server: origin.URL, Token: "pjt_redirect_secret", Dir: t.TempDir(), CAFile: caFile,
	})
	if err == nil {
		t.Fatal("redirect unexpectedly issued an identity")
	}
	if forwarded.Load() {
		t.Fatal("join token was forwarded to a redirect target")
	}
}

// ING-35: with --ca-pin the agent must persist the ISSUING CA (the top of the
// chain the control plane presents), not the pinned LEAF, as the control-plane
// trust (server-ca.pem). Pinning the leaf means a routine server-certificate
// renewal — a fresh leaf under the SAME CA — breaks mTLS on every pinned agent,
// because server-ca.pem is loaded as a RootCAs pool to verify the control plane.
// This drives the capture through the real Enroll entry point against a server
// that presents a [leaf, CA] chain.
// A joining agent is told where the server's trust will be kept, and that file
// does not exist until this very enrollment has written it.
func TestEnrollWithPinWritesTheTrustFileItWasGiven(t *testing.T) {
	srv, pin := fakeControl(t)
	dir := t.TempDir()
	trust := filepath.Join(dir, IdentityServerCAFile)
	if _, _, err := Enroll(context.Background(), EnrollOptions{Server: srv.URL, Token: "pjt_good", Dir: dir, Hostname: "h1", CAPin: pin, CAFile: trust}); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(trust); err != nil || !strings.Contains(string(raw), "BEGIN CERTIFICATE") {
		t.Fatalf("the enrolled agent has nothing to verify the control plane with: %v", err)
	}
}

func TestEnrollPinCapturesIssuingCANotLeaf(t *testing.T) {
	ca, err := crypto.GenerateCA("probectl Test CA", time.Hour)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	leafPEM, leafKeyPEM, err := ca.IssueServerCert("control.local", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatalf("issue server leaf: %v", err)
	}
	// Present the full chain [leaf, CA] exactly as a real control plane would.
	chain, err := tls.X509KeyPair(append(append([]byte{}, leafPEM...), ca.CertPEM()...), leafKeyPEM)
	if err != nil {
		t.Fatalf("build server chain: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cert_pem":  testLeafFor(t, csrOf(r)),
			"ca_bundle": "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n",
			"spiffe_id": "spiffe://probectl/tenant/t-1/agent/a-1",
			"tenant_id": "t-1", "agent_id": "a-1", "serial": "ab12",
			"not_after": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
		})
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{chain}}
	srv.StartTLS()
	defer srv.Close()

	// The operator reads the LEAF fingerprint off the server, so first contact
	// still authenticates the exact presented leaf against the pin.
	if block, _ := pem.Decode(leafPEM); block == nil || !bytes.Equal(srv.Certificate().Raw, block.Bytes) {
		t.Fatal("test setup: server did not present our leaf as the first chain cert")
	}
	pin := hex.EncodeToString(crypto.Hash(srv.Certificate().Raw))

	dir := filepath.Join(t.TempDir(), "identity")
	if _, _, err := Enroll(context.Background(), EnrollOptions{
		Server: srv.URL, Token: "pjt_good", Dir: dir, Hostname: "h1", CAPin: pin,
	}); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	serverCA, err := os.ReadFile(filepath.Join(dir, IdentityServerCAFile))
	if err != nil {
		t.Fatalf("server trust not persisted: %v", err)
	}
	// The stored anchor is the ISSUING CA, not the pinned leaf.
	if bytes.Equal(serverCA, leafPEM) {
		t.Fatal("server-ca.pem pinned the LEAF — a server-cert renewal will break every pinned agent (ING-35)")
	}
	if !bytes.Equal(serverCA, ca.CertPEM()) {
		t.Fatalf("server-ca.pem must be the issuing CA\n got: %q\nwant: %q", serverCA, ca.CertPEM())
	}
	// Renewal survives: a DIFFERENT leaf freshly issued under the SAME CA still
	// verifies against the stored anchor (the runtime loads server-ca.pem as a
	// RootCAs pool, so trust flows from the CA to any leaf it signs).
	renewedLeafPEM, _, err := ca.IssueServerCert("control.local", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatalf("issue renewed leaf: %v", err)
	}
	if err := crypto.VerifyPublicCertificateIssuedByPEM(renewedLeafPEM, serverCA); err != nil {
		t.Fatalf("a renewed leaf under the same CA must verify against the stored anchor: %v", err)
	}
	// Guard the point of the fix: the renewed leaf would NOT verify against the
	// pinned leaf, so the old leaf-pin behavior is exactly what breaks renewal.
	if err := crypto.VerifyPublicCertificateIssuedByPEM(renewedLeafPEM, leafPEM); err == nil {
		t.Fatal("renewed leaf unexpectedly verified against the LEAF anchor; the regression would go undetected")
	}
}

// The test above says "exactly as a real control plane would", and a real one sent its own certificate alone.
// Its agents kept that one, and the renewal after nine months would have locked them all out (DPR-1351). They
// are helped as soon as the server sends its authority, before the certificate changes.
func TestAnAgentOfAServerThatSentNoAuthorityOutlivesARenewal(t *testing.T) {
	ca, err := crypto.GenerateCA("probectl on server", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var presented tls.Certificate
	present := func(certificate, key []byte) {
		t.Helper()
		if presented, err = tls.X509KeyPair(certificate, key); err != nil {
			t.Fatal(err)
		}
	}
	first, firstKey, err := ca.IssueServerCert("server", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	present(first, firstKey)
	const tenant, agentID = "11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333"
	id := crypto.AgentSPIFFEID(tenant, agentID)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cert, _, err := testLeafCA.SignCSR([]byte(csrOf(r)), id, time.Hour)
		if err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cert_pem": string(cert), "ca_bundle": string(testLeafCA.CertPEM()), "spiffe_id": id,
			"tenant_id": tenant, "agent_id": agentID, "serial": "ab12", "not_after": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{presented}}, nil
	}}
	srv.StartTLS()
	defer srv.Close()

	dir := filepath.Join(t.TempDir(), "identity")
	block, _ := pem.Decode(first)
	if _, _, err := Enroll(t.Context(), EnrollOptions{Server: srv.URL, Token: "pjt_good", Dir: dir, Hostname: "h1", CAPin: hex.EncodeToString(crypto.Hash(block.Bytes))}); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, IdentityServerCAFile)
	trusts := func() string {
		t.Helper()
		raw, err := os.ReadFile(own)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	rotate := func(trust string) error {
		_, err := Rotate(t.Context(), srv.URL, filepath.Join(dir, IdentityCertFile), filepath.Join(dir, IdentityKeyFile), trust)
		return err
	}
	if trusts() != string(first) {
		t.Fatalf("test setup: the agent trusts %s", trusts())
	}
	present(append(bytes.Clone(first), ca.CertPEM()...), firstKey)
	managed := filepath.Join(t.TempDir(), "company.pem")
	if err := os.WriteFile(managed, first, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rotate(managed); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(managed); string(raw) != string(first) || trusts() != string(first) {
		t.Fatal("a trust file that somebody manages was changed")
	}
	if err := rotate(own); err != nil || trusts() != string(ca.CertPEM()) {
		t.Fatalf("the server sent its authority and the agent does not trust it: %v\n%s", err, trusts())
	}
	renewed, renewedKey, err := ca.IssueServerCert("server", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	present(append(bytes.Clone(renewed), ca.CertPEM()...), renewedKey)
	if err := rotate(own); err != nil {
		t.Fatalf("the renewed certificate locks the agent out: %v", err)
	}
	if err := rotate(managed); err == nil {
		t.Fatal("the certificate of before verifies the renewed one, so this test proves nothing")
	}
}

// A WRONG pin must refuse before anything is sent (no TOFU fallback).
func TestEnrollRefusesPinMismatch(t *testing.T) {
	srv, _ := fakeControl(t)
	wrong := hex.EncodeToString(crypto.Hash([]byte("not the server cert")))
	_, _, err := Enroll(context.Background(), EnrollOptions{
		Server: srv.URL, Token: "pjt_good", Dir: t.TempDir(), CAPin: wrong,
	})
	if err == nil {
		t.Fatal("pin mismatch was accepted (first-contact trust broken)")
	}
}

func TestEnrollRejectsPlaintextServerByDefault(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	_, _, err := Enroll(context.Background(), EnrollOptions{
		Server: "http://127.0.0.1:1", Token: "pjt_good", Dir: dir, Hostname: "h1",
	})
	if err == nil || !strings.Contains(err.Error(), "plaintext http:// enrollment is refused") {
		t.Fatalf("plaintext server should be refused before network use, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, IdentityKeyFile)); !os.IsNotExist(err) {
		t.Fatal("identity material written despite plaintext URL refusal")
	}
}

func TestEnrollPlaintextOverrideIsLoopbackOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	_, _, err := Enroll(context.Background(), EnrollOptions{
		Server:                 "http://control.example:8443",
		Token:                  "pjt_good",
		Dir:                    dir,
		Hostname:               "h1",
		AllowPlaintextLoopback: true,
	})
	if err == nil || !strings.Contains(err.Error(), "limited to localhost/loopback") {
		t.Fatalf("non-loopback plaintext override should be refused, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, IdentityKeyFile)); !os.IsNotExist(err) {
		t.Fatal("identity material written despite non-loopback plaintext URL refusal")
	}
}

func TestEnrollAllowsPlaintextLoopbackWithExplicitOverride(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/enroll/agent" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cert_pem":  testLeafFor(t, csrOf(r)),
			"ca_bundle": "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n",
			"spiffe_id": "spiffe://probectl/tenant/t-1/agent/a-1",
			"tenant_id": "t-1", "agent_id": "a-1", "serial": "ab12",
			"not_after": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
		})
	}))
	defer srv.Close()

	dir := filepath.Join(t.TempDir(), "identity")
	if _, _, err := Enroll(context.Background(), EnrollOptions{
		Server:                 srv.URL,
		Token:                  "pjt_good",
		Dir:                    dir,
		Hostname:               "h1",
		AllowPlaintextLoopback: true,
	}); err != nil {
		t.Fatalf("explicit loopback override should allow local dev enrollment: %v", err)
	}
	if !identityPresent(dir) {
		t.Fatal("loopback plaintext override did not write the enrolled identity")
	}
}

// A rejected token surfaces the HTTP status and writes no identity material.
func TestEnrollBadTokenWritesNothing(t *testing.T) {
	const echoedSecret = "enrollment-secret-fixture"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, echoedSecret, http.StatusUnauthorized)
	}))
	defer srv.Close()
	pin := hex.EncodeToString(crypto.Hash(srv.Certificate().Raw))
	dir := filepath.Join(t.TempDir(), "identity")
	_, _, err := Enroll(t.Context(), EnrollOptions{
		Server: srv.URL, Token: echoedSecret, Dir: dir, CAPin: pin,
	})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatal("enrollment did not surface the HTTP refusal")
	}
	if strings.Contains(err.Error(), echoedSecret) {
		t.Fatal("enrollment disclosed the response body")
	}
	if _, err := os.Stat(filepath.Join(dir, IdentityKeyFile)); !os.IsNotExist(err) {
		t.Fatal("identity material written despite refusal")
	}
}

// RotationDue pins the 2/3-lifetime policy (ADR decision 3).
func TestRotationDueSVIDPolicy(t *testing.T) {
	nb := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(24 * time.Hour)
	if RotationDue(nb, na, nb.Add(8*time.Hour)) {
		t.Fatal("rotation due at 1/3 lifetime (too eager)")
	}
	if !RotationDue(nb, na, nb.Add(17*time.Hour)) {
		t.Fatal("rotation NOT due past 2/3 lifetime")
	}
	if !RotationDue(nb, na, na.Add(time.Hour)) {
		t.Fatal("rotation NOT due after expiry")
	}
}

func TestRotateRejectsPlaintextServerBeforeReadingIdentity(t *testing.T) {
	if _, err := Rotate(context.Background(), "http://127.0.0.1:1", "missing-cert", "missing-key", "missing-ca"); err == nil ||
		!strings.Contains(err.Error(), "plaintext http:// enrollment is refused") {
		t.Fatalf("rotation should reject plaintext server before reading identity files, got %v", err)
	}
}

// DPR-020: the join token is single-use, so an unwritable identity directory
// must be refused BEFORE the control plane is asked to redeem it.
func TestEnrollRefusesUnwritableDirBeforeRedeemingToken(t *testing.T) {
	var requests int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&requests, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	pin := fmt.Sprintf("%x", crypto.Hash(srv.Certificate().Raw))
	// A regular file where the directory should be: MkdirAll fails.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Enroll(context.Background(), EnrollOptions{
		Server: srv.URL, Token: "pjt_single_use", Dir: filepath.Join(blocker, "identity"), CAPin: pin,
	})
	if err == nil {
		t.Fatal("an unusable identity directory must be refused")
	}
	if !strings.Contains(err.Error(), "nothing was redeemed") {
		t.Fatalf("refusal must say the token was not consumed, got: %v", err)
	}
	if n := atomic.LoadInt32(&requests); n != 0 {
		t.Fatalf("the control plane must not be contacted before the directory is proven writable (got %d requests)", n)
	}
}

// DPR-021: with --ca-file the same bundle is persisted as the server trust,
// so the printed config snippet points the runtime at a file that verifies
// the control plane rather than at the agent-CA bundle.
func TestEnrollPersistsServerTrustFromCAFile(t *testing.T) {
	srv, _ := fakeControl(t)
	caFile := filepath.Join(t.TempDir(), "server-ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "identity")
	if _, _, err := Enroll(context.Background(), EnrollOptions{
		Server: srv.URL, Token: "pjt_good", Dir: dir, Hostname: "h1", CAFile: caFile,
	}); err != nil {
		t.Fatalf("enroll with --ca-file: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, IdentityServerCAFile))
	if err != nil {
		t.Fatalf("server trust not persisted: %v", err)
	}
	if !bytes.Equal(got, caPEM) {
		t.Fatal("server-ca.pem must be the --ca-file bundle")
	}
	agentCA, _ := os.ReadFile(filepath.Join(dir, IdentityCAFile))
	if bytes.Equal(agentCA, caPEM) {
		t.Fatal("the agent-CA bundle and the server trust are different files with different jobs")
	}
}

// G9: enrollment delivers the deployment's test-bundle public key; the agent
// stores it as testsync.pub (owner-only) beside its certificate, where
// test_sync looks by default. A key that is not an Ed25519 public key is
// refused rather than stored.
func TestEnrollWritesTestSyncPublicKey(t *testing.T) {
	_, pub, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	serve := func(key string) (*httptest.Server, string) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cert_pem":  testLeafFor(t, csrOf(r)),
				"ca_bundle": "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n",
				"spiffe_id": "spiffe://probectl/tenant/t-1/agent/a-1",
				"tenant_id": "t-1", "agent_id": "a-1", "serial": "ab12",
				"not_after":           time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339Nano),
				"testsync_public_key": key,
			})
		}))
		t.Cleanup(srv.Close)
		return srv, hex.EncodeToString(crypto.Hash(srv.Certificate().Raw))
	}

	srv, pin := serve(string(pub))
	dir := filepath.Join(t.TempDir(), "identity")
	if _, _, err := Enroll(context.Background(), EnrollOptions{Server: srv.URL, Token: "pjt_x", Dir: dir, CAPin: pin}); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, TestSyncPublicKeyFileName))
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("testsync.pub = %q, %v; want the delivered key", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, TestSyncPublicKeyFileName)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("testsync.pub mode %v, want 0600", fi.Mode().Perm())
	}

	srv, pin = serve("-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n")
	dir = filepath.Join(t.TempDir(), "identity")
	if _, _, err := Enroll(context.Background(), EnrollOptions{Server: srv.URL, Token: "pjt_x", Dir: dir, CAPin: pin}); err == nil {
		t.Fatal("an unusable test-bundle key must fail enrollment, not be stored")
	}
	if _, err := os.Stat(filepath.Join(dir, TestSyncPublicKeyFileName)); err == nil {
		t.Fatal("an unusable key was written")
	}
}
