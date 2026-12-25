// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/crypto"
)

// Agent-side enrollment + SVID rotation (Sprint 11, ADR
// docs/adr/agent-enrollment.md). The private key is generated HERE and never
// leaves the host; the control plane signs a CSR and returns the leaf chain +
// trust bundle. Rotation proves the CURRENT identity (key possession over the
// new CSR) and atomically replaces the on-disk material —
// crypto.ClientMTLSConfigRotating picks the swap up per-handshake, no restart.

// Identity file names inside the identity directory (the agent config's TLS
// paths point at these).
const (
	IdentityCertFile = "cert.pem"
	IdentityKeyFile  = "key.pem"
	IdentityCAFile   = "ca.pem"
	// IdentityServerCAFile is the trust the agent uses to verify the CONTROL
	// PLANE (its gRPC listener presents the API's server certificate). It is
	// captured at enrollment from --ca-file, or from the pinned certificate
	// when --ca-pin was used, so the printed config snippet is correct as-is
	// (DPR-021). ca.pem stays the agent-CA bundle for SVID rotation.
	IdentityServerCAFile = "server-ca.pem"
)

// issuedIdentity mirrors the control plane's response shape.
type issuedIdentity struct {
	CertPEM  string    `json:"cert_pem"`
	CABundle string    `json:"ca_bundle"`
	SPIFFEID string    `json:"spiffe_id"`
	TenantID string    `json:"tenant_id"`
	AgentID  string    `json:"agent_id"`
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
	// TestSyncPublicKey is the deployment's test-bundle public key (G9), sent
	// when central test distribution is configured; written as testsync.pub.
	TestSyncPublicKey string `json:"testsync_public_key,omitempty"`
}

// EnrollOptions configures the first-contact bootstrap.
type EnrollOptions struct {
	Server                 string // control-plane base URL (https://host:8443)
	Token                  string // one-time join token (pjt_...)
	ExpectedTenant         string // optional tenant UUID assertion, never enrollment authority
	Dir                    string // identity directory (key/cert/bundle land here, 0600)
	Hostname               string // defaults to os.Hostname()
	Version                string
	AllowPlaintextLoopback bool // dev/test only: allow http://localhost or loopback IP
	// CAPin authenticates the SERVER on first contact in self-signed
	// deployments: hex sha256 of the server certificate (printed when the
	// token is minted). A provided pin that mismatches REFUSES (no TOFU).
	CAPin string
	// CAFile verifies the server against a CA bundle instead (CA-issued certs).
	CAFile string
	// Store is an optional platform store that commits a whole identity at once.
	Store EnrollmentStore
}

// EnrollmentMaterial is one coherent device identity and its two trust roots.
type EnrollmentMaterial struct {
	Certificate []byte `json:"certificate"`
	PrivateKey  []byte `json:"private_key"`
	IssuerCA    []byte `json:"issuer_ca"`
	ServerCA    []byte `json:"server_ca"`
}

// EnrollmentStore keeps the device's private identity together across rotation.
type EnrollmentStore interface {
	Lock() (func(), error)
	Load() (EnrollmentMaterial, error)
	Save(EnrollmentMaterial) error
}

// CheckExistingEnrollment reports whether the directory already has a usable
// identity for the asserted tenant. A partial or mismatched identity fails
// closed so a retried deployment cannot replace it or consume another token.
func CheckExistingEnrollment(dir, tenant string) (bool, error) {
	if !validEnrollmentTenant(tenant) || dir == "" {
		return false, errors.New("enroll: an identity directory and canonical expected tenant UUID are required")
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		if _, linkErr := os.Lstat(dir); errors.Is(linkErr, os.ErrNotExist) {
			return false, nil
		}
		return false, errors.New("enroll: existing identity directory cannot be read")
	}
	if err != nil {
		return false, errors.New("enroll: existing identity directory cannot be read")
	}
	if len(entries) == 0 {
		return false, nil
	}
	cfg, err := crypto.ClientMTLSConfig(filepath.Join(dir, IdentityCertFile), filepath.Join(dir, IdentityKeyFile), filepath.Join(dir, IdentityCAFile))
	if err != nil || len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) == 0 {
		return false, errors.New("enroll: existing identity is incomplete or cannot be used")
	}
	leaf, err := crypto.ParseCertificate(cfg.Certificates[0].Certificate[0])
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false, errors.New("enroll: existing identity certificate is invalid or expired")
	}
	id, err := crypto.SPIFFEIDFromCert(leaf)
	if err != nil || id.TenantID != tenant {
		return false, errors.New("enroll: existing identity does not match the expected tenant")
	}
	return true, nil
}

func validEnrollmentTenant(tenant string) bool {
	id, err := uuid.Parse(tenant)
	return err == nil && id != uuid.Nil && id.String() == tenant
}

// ReadEnrollmentToken reads one bounded join token supplied through stdin by
// the device manager. Errors contain neither input bytes nor the token.
func ReadEnrollmentToken(input io.Reader) (string, error) {
	const maxInput = 128
	raw, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	defer crypto.Zeroize(raw)
	if err != nil || len(raw) > maxInput {
		return "", errors.New("enroll: could not read one enrollment token from standard input")
	}
	token := bytes.TrimSpace(raw)
	value, ok := bytes.CutPrefix(token, []byte("pjt_"))
	if !ok || len(value) != 64 {
		return "", errors.New("enroll: standard input did not contain one valid join token")
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errors.New("enroll: standard input did not contain one valid join token")
		}
	}
	return string(token), nil
}

// Enroll redeems the join token for the first SVID and writes the identity
// directory. The token alone selects the tenant. An optional assertion asks
// the server to refuse a token issued for a different tenant before redemption.
func Enroll(ctx context.Context, o EnrollOptions) (spiffeID string, notAfter time.Time, err error) {
	if o.Server == "" || o.Token == "" || o.Dir == "" {
		return "", time.Time{}, fmt.Errorf("enroll: --server, an enrollment token, and --dir are required")
	}
	if o.ExpectedTenant != "" && !validEnrollmentTenant(o.ExpectedTenant) {
		return "", time.Time{}, errors.New("enroll: --expected-tenant must be a canonical tenant UUID")
	}
	if o.Store != nil && (o.CAFile == "" || o.CAPin != "" || o.ExpectedTenant == "") {
		return "", time.Time{}, errors.New("enroll: managed identity requires an explicit server CA bundle and expected tenant")
	}
	if o.Hostname == "" {
		o.Hostname, _ = os.Hostname()
	}
	endpoint, err := enrollmentEndpoint(o.Server, "/enroll/agent", o.AllowPlaintextLoopback)
	if err != nil {
		return "", time.Time{}, err
	}
	csrPEM, keyPEM, err := crypto.CreateCSR(o.Hostname)
	if err != nil {
		return "", time.Time{}, err
	}
	hc, serverTrust, err := enrollHTTPClientCapturing(o.CAPin, o.CAFile)
	if err != nil {
		return "", time.Time{}, err
	}
	// DPR-020: the join token is single-use and is consumed by the POST below.
	// Prove the identity directory is writable BEFORE redeeming it, so a
	// read-only volume or a wrong --dir costs a clear error, not a burned
	// token plus an identity that was issued and then lost.
	if o.Store != nil {
		unlock, err := o.Store.Lock()
		if err != nil {
			return "", time.Time{}, err
		}
		defer unlock()
		current, err := o.Store.Load()
		if err == nil {
			defer crypto.Zeroize(current.PrivateKey)
			leaf, err := firstCert(current.Certificate)
			if err != nil {
				return "", time.Time{}, err
			}
			id, err := crypto.SPIFFEIDFromCert(leaf)
			now := time.Now()
			if err != nil || id.TenantID != o.ExpectedTenant || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
				return "", time.Time{}, errors.New("enroll: existing managed identity cannot be reused for the expected tenant")
			}
			if !crypto.SameCertificateTrust(current.ServerCA, serverTrust()) {
				return "", time.Time{}, errors.New("enroll: supplied CA bundle differs from the enrolled device's control-plane trust")
			}
			return id.String(), leaf.NotAfter, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", time.Time{}, err
		}
	} else if err := ensureWritableIdentityDir(o.Dir); err != nil {
		return "", time.Time{}, err
	}
	request := map[string]string{
		"token": o.Token, "csr_pem": string(csrPEM), "hostname": o.Hostname, "version": o.Version,
	}
	if o.ExpectedTenant != "" {
		// Older servers refuse this attestor before consuming the token.
		request["attestor"] = "join-token-bound"
		request["expected_tenant"] = o.ExpectedTenant
	}
	id, err := postIdentity(ctx, hc, endpoint, request)
	if err != nil {
		return "", time.Time{}, err
	}
	if o.ExpectedTenant != "" && !enrollmentTenantMatches(id, o.ExpectedTenant) {
		return "", time.Time{}, errors.New("enroll: the issued certificate does not match the expected tenant")
	}
	if o.Store != nil {
		if err := checkTestSyncPublicKey(id.TestSyncPublicKey); err != nil {
			return "", time.Time{}, err
		}
		if err := o.Store.Save(EnrollmentMaterial{
			Certificate: []byte(id.CertPEM), PrivateKey: keyPEM,
			IssuerCA: []byte(id.CABundle), ServerCA: serverTrust(),
		}); err != nil {
			return "", time.Time{}, err
		}
		return id.SPIFFEID, id.NotAfter, nil
	}
	if err := writeIdentityDir(o.Dir, []byte(id.CertPEM), keyPEM, []byte(id.CABundle)); err != nil {
		return "", time.Time{}, err
	}
	// DPR-021: persist the server trust the enrollment itself verified against
	// (the CA bundle, or the pinned certificate) so the runtime can verify
	// the gRPC listener with the same trust and the receipt is correct as-is.
	if pemBytes := serverTrust(); len(pemBytes) > 0 {
		if err := writeOwnerOnly(filepath.Join(o.Dir, IdentityServerCAFile), pemBytes); err != nil {
			return "", time.Time{}, err
		}
	}
	// G9: the key every pulled central test bundle must verify against. It
	// arrives over the same token-authenticated, server-verified exchange as
	// the SVID; test_sync turns on by default when it is present.
	if err := writeTestSyncPublicKey(o.Dir, id.TestSyncPublicKey); err != nil {
		return "", time.Time{}, err
	}
	return id.SPIFFEID, id.NotAfter, nil
}

func enrollmentTenantMatches(issued *issuedIdentity, tenant string) bool {
	leaf, _ := pem.Decode([]byte(issued.CertPEM))
	if leaf == nil || leaf.Type != "CERTIFICATE" {
		return false
	}
	cert, err := crypto.ParseCertificate(leaf.Bytes)
	if err != nil {
		return false
	}
	id, err := crypto.SPIFFEIDFromCert(cert)
	return err == nil && id.TenantID == tenant && id.String() == issued.SPIFFEID
}

// writeTestSyncPublicKey persists the enrollment-delivered test-bundle public
// key as testsync.pub. Absent (distribution off) writes nothing; a value that
// is not an Ed25519 public-key PEM is refused rather than stored.
func writeTestSyncPublicKey(dir, pemText string) error {
	if strings.TrimSpace(pemText) == "" {
		return nil
	}
	if err := checkTestSyncPublicKey(pemText); err != nil {
		return err
	}
	return writeOwnerOnly(filepath.Join(dir, TestSyncPublicKeyFileName), []byte(pemText))
}

// checkTestSyncPublicKey accepts an absent key (distribution off) or an
// Ed25519 public-key PEM; anything else is refused.
func checkTestSyncPublicKey(pemText string) error {
	if strings.TrimSpace(pemText) == "" {
		return nil
	}
	if _, err := crypto.VerifyEd25519([]byte(pemText), []byte("probectl-testsync-key-check"), make([]byte, 64)); err != nil {
		return fmt.Errorf("enroll: control plane sent an unusable test-bundle public key: %w", err)
	}
	return nil
}

// EnrollStatusError is returned when the control plane answers an enrollment
// request with a non-200 status. A 4xx is a DEFINITIVE rejection (a bad, used,
// expired, or revoked token; a malformed CSR) — first-boot enrollment fails
// fast on it. A 5xx is transient and worth retrying (a transport error surfaces
// as a different error type and is likewise treated as transient).
type EnrollStatusError struct {
	StatusCode int
}

func (e *EnrollStatusError) Error() string {
	return fmt.Sprintf("enroll: server answered HTTP %d", e.StatusCode)
}

// Definitive reports whether the rejection is permanent (4xx) and must not be
// retried with the same token.
func (e *EnrollStatusError) Definitive() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500
}

// EnsureIdentity performs OPTIONAL first-boot enrollment. It is idempotent and
// fail-closed:
//   - if an identity already exists in o.Dir it does nothing (a present
//     identity is never overwritten — renewal is RotationLoop's job);
//   - else if o.Token is empty it does nothing (the caller's normal
//     "pre-provisioned identity" path applies, unchanged);
//   - else it enrolls, retrying on TRANSIENT failures (e.g. the control plane
//     is not up yet) with capped backoff up to a bounded window, and failing
//     fast on a DEFINITIVE token rejection (4xx). The token is never logged.
func EnsureIdentity(ctx context.Context, o EnrollOptions, log *slog.Logger) error {
	if identityPresent(o.Dir) {
		return nil
	}
	if o.Token == "" {
		// DPR-131: no identity AND no join token is a misconfiguration, not a
		// pre-seeded identity. Returning nil here let the agent start and fail
		// later inside the mTLS dial, reporting a missing certificate file
		// rather than the missing enrollment it actually needs. There is no
		// plaintext or token-less agent transport, so say so now.
		return fmt.Errorf("enroll-on-boot: no agent identity in %s and no join token — mint one with "+
			"`probectl-control enroll-token -tenant <uuid>` and pass it as PROBECTL_AGENT_JOIN_TOKEN "+
			"(or enroll.token_file), or provision the SVID out of band", o.Dir)
	}
	if o.Server == "" {
		return fmt.Errorf("enroll-on-boot: a join token was provided but no control-plane server is set (set identity.server or enroll.server)")
	}
	if log == nil {
		log = slog.Default()
	}
	const maxWindow = 5 * time.Minute
	deadline := time.Now().Add(maxWindow)
	backoff := time.Second
	for attempt := 1; ; attempt++ {
		spiffeID, notAfter, err := Enroll(ctx, o)
		if err == nil {
			log.Info("enroll-on-boot: enrolled", "spiffe_id", spiffeID,
				"svid_expires", notAfter.UTC().Format(time.RFC3339))
			return nil
		}
		var se *EnrollStatusError
		if errors.As(err, &se) && se.Definitive() {
			return fmt.Errorf("enroll-on-boot: control plane refused the join token (%w) — mint a fresh single-use token and retry", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("enroll-on-boot: giving up after %s of transient failures: %w", maxWindow, err)
		}
		log.Warn("enroll-on-boot: attempt failed (transient), retrying",
			"attempt", attempt, "retry_in", backoff.String(), "error", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// identityPresent reports whether a cert + key already exist in dir — the
// "already enrolled" signal. Expiry is deliberately not checked: an existing
// identity is left to the rotation loop, never silently re-minted (which would
// mint a second identity for the same agent).
func identityPresent(dir string) bool {
	for _, name := range []string{IdentityCertFile, IdentityKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

// Rotate re-issues the on-disk identity over proof of the current one and
// atomically replaces the files. The new identity ALWAYS equals the old
// (the server refuses anything else).
func Rotate(ctx context.Context, server, certFile, keyFile, caFile string) (time.Time, error) {
	endpoint, err := enrollmentEndpoint(server, "/enroll/agent/rotate", false)
	if err != nil {
		return time.Time{}, err
	}
	curCert, err := os.ReadFile(certFile)
	if err != nil {
		return time.Time{}, err
	}
	curKey, err := os.ReadFile(keyFile)
	if err != nil {
		return time.Time{}, err
	}
	// Only the first enrollment may use a server certificate pin.
	hc, err := enrollHTTPClient("", caFile)
	if err != nil {
		return time.Time{}, err
	}
	chain := &presentedChain{}
	hc.Transport.(*http.Transport).TLSClientConfig.VerifyPeerCertificate = chain.keep
	id, newKeyPEM, err := rotateThroughEitherDoor(ctx, hc, endpoint, curCert, curKey, issuerBeside(certFile))
	if err != nil {
		return time.Time{}, err
	}
	dir := filepath.Dir(certFile)
	if err := chain.improveTrust(dir, caFile); err != nil {
		return time.Time{}, err
	}
	if err := writeIdentityDir(dir, []byte(id.CertPEM), newKeyPEM, []byte(id.CABundle)); err != nil {
		return time.Time{}, err
	}
	if err := writeTestSyncPublicKey(dir, id.TestSyncPublicKey); err != nil {
		return time.Time{}, err
	}
	return id.NotAfter, nil
}

// presentedChain is what a server showed in a handshake that was verified.
type presentedChain struct {
	mu  sync.Mutex
	raw [][]byte
}

func (c *presentedChain) keep(raw [][]byte, _ [][]*x509.Certificate) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.raw = raw
	return nil
}

// improveTrust helps an agent that joined by a fingerprint when the server sent nothing but its own
// certificate. The agent trusts only that one, and the next renewal would lock it out (DPR-1351). As soon
// as the same certificate comes with its authority, the agent trusts the authority instead. A trust file
// that an operator manages is left alone.
func (c *presentedChain) improveTrust(dir, caFile string) error {
	own := filepath.Join(dir, IdentityServerCAFile)
	if caFile == "" || filepath.Clean(caFile) != own {
		return nil
	}
	current, err := os.ReadFile(own)
	if err != nil {
		return err
	}
	c.mu.Lock()
	better := crypto.BetterServerAnchor(current, c.raw, nil)
	c.mu.Unlock()
	if better == nil {
		return nil
	}
	return writeOwnerOnly(own, better)
}

// RotateStoredIdentity renews an identity using the same proof protocol as
// disk-backed agents. The pinned server CA stays with the replacement unit.
func RotateStoredIdentity(ctx context.Context, server string, store EnrollmentStore, expected crypto.SPIFFEID) (time.Time, error) {
	endpoint, err := enrollmentEndpoint(server, "/enroll/agent/rotate", false)
	if err != nil {
		return time.Time{}, err
	}
	unlock, err := store.Lock()
	if err != nil {
		return time.Time{}, err
	}
	defer unlock()
	material, err := store.Load()
	if err != nil {
		return time.Time{}, err
	}
	defer crypto.Zeroize(material.PrivateKey)
	leaf, err := firstCert(material.Certificate)
	if err != nil {
		return time.Time{}, err
	}
	if id, err := crypto.SPIFFEIDFromCert(leaf); err != nil || id != expected {
		return time.Time{}, errors.New("rotate: stored device identity changed")
	}
	hc, err := enrollmentClientForCA(material.ServerCA)
	if err != nil {
		return time.Time{}, err
	}
	id, newKeyPEM, err := rotateThroughEitherDoor(ctx, hc, endpoint, material.Certificate, material.PrivateKey, material.IssuerCA)
	if err != nil {
		return time.Time{}, err
	}
	defer crypto.Zeroize(newKeyPEM)
	if err := store.Save(EnrollmentMaterial{
		Certificate: []byte(id.CertPEM), PrivateKey: newKeyPEM,
		IssuerCA: []byte(id.CABundle), ServerCA: material.ServerCA,
	}); err != nil {
		return time.Time{}, err
	}
	return id.NotAfter, nil
}

func requestRotation(ctx context.Context, hc *http.Client, endpoint string, curCert, curKey []byte) (*issuedIdentity, []byte, error) {
	leaf, err := firstCert(curCert)
	if err != nil {
		return nil, nil, err
	}
	oldID, err := crypto.RegisteredSPIFFEIDFromCert(leaf)
	if err != nil {
		return nil, nil, fmt.Errorf("rotate: current identity: %w", err)
	}
	csrPEM, newKeyPEM, err := crypto.CreateCSR(leaf.Subject.CommonName)
	if err != nil {
		return nil, nil, err
	}
	proof, err := crypto.ECDSASignPEM(curKey, csrPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("rotate: sign possession proof: %w", err)
	}
	id, err := postIdentity(ctx, hc, endpoint, map[string]string{
		"cert_pem": string(curCert), "csr_pem": string(csrPEM), "proof": hex.EncodeToString(proof),
	})
	if err != nil {
		return nil, nil, err
	}
	newLeaf, err := firstCert([]byte(id.CertPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("rotate: issued identity: %w", err)
	}
	newID, err := crypto.RegisteredSPIFFEIDFromCert(newLeaf)
	if err != nil || newID != oldID || id.SPIFFEID != oldID.String() ||
		id.TenantID != oldID.TenantID || id.AgentID != oldID.AgentID {
		return nil, nil, fmt.Errorf("rotate: issued identity changed tenant, agent or plane")
	}
	// G9: validate the test-bundle key BEFORE replacing the identity, so an
	// unusable key refuses the whole rotation instead of half-applying it.
	if err := checkTestSyncPublicKey(id.TestSyncPublicKey); err != nil {
		return nil, nil, err
	}
	return id, newKeyPEM, nil
}

// ValidateEvidenceRotation makes an optional collector's short-lived entity
// SVID renewable as one atomic identity unit. The separate server trust file
// stays outside the rotated issuing-CA bundle, and the endpoint must be TLS.
func ValidateEvidenceRotation(server, certFile, keyFile, serverCAFile string) error {
	if _, err := enrollmentEndpoint(server, "/enroll/agent/rotate", false); err != nil {
		return fmt.Errorf("evidence rotation endpoint: %w", err)
	}
	dir := filepath.Clean(filepath.Dir(certFile))
	if filepath.Clean(filepath.Dir(keyFile)) != dir ||
		filepath.Clean(filepath.Dir(serverCAFile)) != dir ||
		filepath.Base(certFile) != IdentityCertFile ||
		filepath.Base(keyFile) != IdentityKeyFile ||
		filepath.Base(serverCAFile) != IdentityServerCAFile {
		return fmt.Errorf("evidence rotation requires cert.pem, key.pem and server-ca.pem in one dedicated directory")
	}
	return nil
}

// ValidateDistinctIdentityDirs prevents a rotated evidence unit from swapping
// the ordinary agent or listener certificate through a path or symlink alias.
func ValidateDistinctIdentityDirs(evidenceCertFile, ordinaryCertFile string) error {
	evidenceDir, err := filepath.Abs(filepath.Dir(evidenceCertFile))
	if err != nil {
		return err
	}
	ordinaryDir, err := filepath.Abs(filepath.Dir(ordinaryCertFile))
	if err != nil {
		return err
	}
	if evidenceDir == ordinaryDir {
		return fmt.Errorf("evidence identity directory must differ from ordinary identity directory")
	}
	resolvedEvidence, evidenceErr := filepath.EvalSymlinks(evidenceDir)
	resolvedOrdinary, ordinaryErr := filepath.EvalSymlinks(ordinaryDir)
	if evidenceErr == nil && ordinaryErr == nil && resolvedEvidence == resolvedOrdinary {
		return fmt.Errorf("evidence and ordinary identity directories resolve to the same directory")
	}
	return nil
}

// RotationLoop rotates the identity once 2/3 of its lifetime has passed,
// checking every interval (default 1m). It never gives up: a failed rotation
// retries on the next tick while the current SVID is still valid, and logs
// loudly once past the rotation point.
func RotationLoop(ctx context.Context, log *slog.Logger, server, certFile, keyFile, caFile string, interval time.Duration) {
	RotationLoopOnSuccess(ctx, log, server, certFile, keyFile, caFile, interval, nil)
}

// RotationLoopOnSuccess lets optional evidence senders refresh their current
// observations immediately after the new SVID is atomically installed. The
// callback must be nonblocking; raw telemetry never waits on it.
func RotationLoopOnSuccess(ctx context.Context, log *slog.Logger, server, certFile, keyFile, caFile string,
	interval time.Duration, onSuccess func()) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			log.Warn("identity rotation: cannot read certificate", "error", err.Error())
			continue
		}
		leaf, err := firstCert(certPEM)
		if err != nil {
			log.Warn("identity rotation: cannot parse certificate", "error", err.Error())
			continue
		}
		if !RotationDue(leaf.NotBefore, leaf.NotAfter, time.Now()) {
			continue
		}
		notAfter, err := Rotate(ctx, server, certFile, keyFile, caFile)
		if err != nil {
			log.Error("identity rotation FAILED (will retry; this identity is refused after expiry)",
				"error", err.Error(), "expires", leaf.NotAfter.UTC().Format(time.RFC3339))
			continue
		}
		log.Info("agent SVID rotated", "not_after", notAfter.UTC().Format(time.RFC3339))
		if onSuccess != nil {
			onSuccess()
		}
	}
}

// RotationDue reports whether now is past 2/3 of the certificate's lifetime
// (ADR decision 3). Exported for tests.
func RotationDue(notBefore, notAfter, now time.Time) bool {
	life := notAfter.Sub(notBefore)
	if life <= 0 {
		return true
	}
	return now.After(notBefore.Add(life * 2 / 3))
}

// --- plumbing ---------------------------------------------------------------

// enrollHTTPClientCapturing is enrollHTTPClient plus a function that returns
// the server trust material to persist: the --ca-file bytes, or — under a pin
// — the AUTHORITY behind the certificate that the server presented (PEM), so
// that a renewed certificate still verifies (ING-35, crypto.ServerAnchor).
// Neither: nothing (system roots verify the gRPC server too).
func enrollHTTPClientCapturing(caPin, caFile string) (*http.Client, func() []byte, error) {
	if caPin == "" && caFile != "" {
		// Persist the exact CA that verified the enrollment connection even
		// if a managed file is replaced during the request.
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return nil, nil, err
		}
		client, err := enrollmentClientForCA(caPEM)
		return client, func() []byte { return caPEM }, err
	}
	var (
		mu       sync.Mutex
		captured []byte
	)
	hc, err := enrollHTTPClient(caPin, caFile)
	if err != nil {
		return nil, nil, err
	}
	if caPin != "" {
		inner := hc.Transport.(*http.Transport).TLSClientConfig.VerifyPeerCertificate
		hc.Transport.(*http.Transport).TLSClientConfig.VerifyPeerCertificate = func(raw [][]byte, chains [][]*x509.Certificate) error {
			if err := inner(raw, chains); err != nil {
				return err
			}
			mu.Lock()
			captured = crypto.ServerAnchor(raw, nil)
			mu.Unlock()
			return nil
		}
	}
	return hc, func() []byte {
		// A file beside a pin can be the one this enrollment is about to write.
		if b, err := os.ReadFile(caFile); caFile != "" && err == nil {
			return b
		}
		mu.Lock()
		defer mu.Unlock()
		return captured
	}, nil
}

func enrollmentClientForCA(caPEM []byte) (*http.Client, error) {
	pool, err := crypto.CertPoolFromPEM(caPEM)
	if err != nil {
		return nil, err
	}
	tlsCfg := crypto.InternalClientTLSConfig()
	tlsCfg.RootCAs = pool
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseIdentityRedirect, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsCfg,
	}}, nil
}

// Refuse every redirect on enrollment and rotation. A 307/308 replays the
// secret-bearing POST body, including join tokens and possession proofs.
func refuseIdentityRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// enrollHTTPClient verifies the server by pin (first contact, self-signed
// quickstarts) or CA bundle; with neither, the system roots apply. A pin
// mismatch fails closed — there is no trust-on-first-use fallback.
func enrollHTTPClient(caPin, caFile string) (*http.Client, error) {
	tlsCfg := crypto.InternalClientTLSConfig() // probectl↔probectl: 1.3 floor
	switch {
	case caPin != "":
		want, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(caPin)))
		if err != nil || len(want) != 32 {
			return nil, fmt.Errorf("enroll: --ca-pin must be a hex sha256 (got %d bytes)", len(want))
		}
		// Pin INSTEAD of chain verification: the pin IS the trust statement
		// (the standard pinning construction; mismatch refuses).
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // replaced by the pin check below
		tlsCfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("enroll: server presented no certificate")
			}
			sum := crypto.Hash(raw[0])
			if !bytes.Equal(sum, want) {
				return fmt.Errorf("enroll: server certificate pin mismatch (refusing; got %s)", hex.EncodeToString(sum))
			}
			return nil
		}
	case caFile != "":
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("enroll: no certificates in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	// PLAT-07: the agent enrolls with a (possibly remote) control plane, so the
	// enrollment client must traverse a mandatory egress proxy when one is set.
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: refuseIdentityRedirect, Transport: &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: tlsCfg,
	}}, nil
}

func postIdentity(ctx context.Context, hc *http.Client, url string, body map[string]string) (*issuedIdentity, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// A proxy or server can echo the enrollment token or other secrets.
		return nil, &EnrollStatusError{StatusCode: resp.StatusCode}
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var id issuedIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, fmt.Errorf("enroll: malformed identity response: %w", err)
	}
	if id.CertPEM == "" || id.CABundle == "" {
		return nil, errors.New("enroll: identity response missing certificate material")
	}
	return &id, nil
}

func enrollmentEndpoint(server, path string, allowPlaintextLoopback bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil {
		return "", fmt.Errorf("enroll: invalid control-plane server URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", errors.New("enroll: control-plane server must be an absolute https:// URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowPlaintextLoopback {
			return "", errors.New("enroll: plaintext http:// enrollment is refused; use https:// or the explicit loopback-only dev override")
		}
		if !isLoopbackHost(u.Hostname()) {
			return "", errors.New("enroll: plaintext enrollment override is limited to localhost/loopback addresses")
		}
	default:
		return "", fmt.Errorf("enroll: unsupported control-plane server scheme %q (want https)", u.Scheme)
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/") + path, nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ensureWritableIdentityDir creates dir (owner-only) and proves a file can be
// created in it, without touching any existing identity material.
func ensureWritableIdentityDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("enroll: identity dir %s is not usable (nothing was redeemed): %w", dir, err)
	}
	probe, err := os.CreateTemp(dir, ".enroll-probe-*")
	if err != nil {
		return fmt.Errorf("enroll: identity dir %s is not writable (nothing was redeemed; fix the mount/permissions and reuse the token): %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// writeOwnerOnly lands one file atomically and durably with owner-only mode
// (R3: fsynced before the rename, the directory after it).
func writeOwnerOnly(path string, data []byte) error {
	return crypto.WriteFileDurable(path, data)
}

// writeIdentityDir lands key/cert/bundle as ONE unit (R3): a fresh version
// directory, fsynced, behind one atomically swapped "current" link, so a
// kill, power loss or full disk leaves the previous identity or the new one,
// never a certificate beside a mismatched or empty key. A pair whose key is
// not its certificate's is refused before anything is written.
func writeIdentityDir(dir string, certPEM, keyPEM, caPEM []byte) error {
	return crypto.InstallIdentity(filepath.Join(dir, IdentityCertFile), filepath.Join(dir, IdentityKeyFile),
		certPEM, keyPEM, map[string][]byte{IdentityCAFile: caPEM})
}

func firstCert(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("identity: no certificate in PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
