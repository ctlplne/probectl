// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package enroll is the agent trust root (Sprint 11 — WIRE-002/RED-002/
// TENANT-103/ARCH-004; ADR docs/adr/agent-enrollment.md): one-time,
// tenant-scoped join tokens bootstrap a CSR-based issuance of short-lived
// SPIFFE SVIDs from the repo-managed root→intermediate agent CA. The Sprint 4
// server-side tenant binding now reads identities THIS package issued.
//
// Security posture, stated:
//   - the TOKEN names the tenant — an agent can never request one;
//   - tokens are single-use (atomic consume), short-lived, stored as hashes;
//   - the agent's private key never leaves the agent (CSR);
//   - the server controls SAN/EKU/TTL — CSR-requested extensions are ignored;
//   - rotation requires proof of the CURRENT identity (chain + possession)
//     and never changes it;
//   - every issued serial is recorded (Sprint 12 revocation feeds from it).
package enroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
	"github.com/ctlplne/probectl/internal/usage"
)

const (
	// DefaultLeafTTL bounds stolen-key exposure (ADR decision 2).
	DefaultLeafTTL = 24 * time.Hour
	// DefaultTokenTTL bounds stolen-token exposure (ADR decision 1).
	DefaultTokenTTL = time.Hour
	// MaxTokenTTL prevents an admin typo or compromised mint path from making
	// a one-use bootstrap secret effectively permanent.
	MaxTokenTTL = 24 * time.Hour

	rootCN  = "probectl agent root"
	interCN = "probectl agent issuing"

	// caSealScope/caSealAAD bind the sealed intermediate key to its purpose —
	// a deployment-global secret, sealed like every other secret at rest.
	caSealScope = "deployment"
	caSealAAD   = "agent-ca-intermediate"
)

// Refusals. ErrInvalidToken is deliberately uninformative (replay, expiry,
// revocation, and unknown all look identical to the caller).
var (
	ErrInvalidToken  = errors.New("enroll: invalid enrollment token")
	ErrBadCSR        = errors.New("enroll: invalid CSR")
	ErrNotOurs       = errors.New("enroll: certificate was not issued by this deployment (fail closed)")
	ErrInvalidProof  = errors.New("enroll: rotation proof invalid")
	ErrRotationUsed  = errors.New("enroll: rotation source already used")
	ErrIdentityFixed = errors.New("enroll: rotation cannot change identity")
	// ErrInvalidCollectorPlane refuses ambiguous bus-collector registrations.
	ErrInvalidCollectorPlane = errors.New("enroll: invalid collector plane")
	ErrEvidencePinRequired   = errors.New("enroll: evidence certificate requires a token pinned to an existing agent")
	// ErrRevoked refuses any issuance for an operator-revoked agent identity
	// (Sprint 12, WIRE-003): no resurrection by re-enrollment or rotation.
	ErrRevoked = errors.New("enroll: agent identity is revoked")
	// ErrQuotaExceeded: the tenant's agent quota (the MSP's commercial cap) is
	// full; a bus collector counts like any other agent (DPR-081).
	ErrQuotaExceeded = errors.New("enroll: tenant agent quota exceeded")
	// ErrTokenTTLTooLong refuses a join-token lifetime beyond the bounded
	// bootstrap window, before generating or storing a secret.
	ErrTokenTTLTooLong = errors.New("enroll: token lifetime exceeds 24h maximum")
)

// EffectiveTokenTTL is shared by the API, CLI and mint service so the stored
// expiry, audit event and one-time display agree on zero/negative defaults.
func EffectiveTokenTTL(ttl time.Duration) (time.Duration, error) {
	if ttl <= 0 {
		return DefaultTokenTTL, nil
	}
	if ttl > MaxTokenTTL {
		return 0, ErrTokenTTLTooLong
	}
	return ttl, nil
}

// tenantRefusal preserves a tenant identity only after the service has resolved
// it from a consumed tenant-bound token or a certificate that verified against
// this deployment's CA. Error deliberately returns only the refusal cause: the
// tenant must never become part of an API error string.
type tenantRefusal struct {
	tenantID string
	cause    error
}

func (e *tenantRefusal) Error() string { return e.cause.Error() }
func (e *tenantRefusal) Unwrap() error { return e.cause }

func refuseTenant(tenantID string, cause error) error {
	return &tenantRefusal{tenantID: tenantID, cause: cause}
}

// RefusalTenant returns the safely resolved tenant carried by a refusal. False
// means the caller must treat the attempt as deployment-scoped; it must never
// infer a tenant from unverified request material.
func RefusalTenant(err error) (string, bool) {
	var refusal *tenantRefusal
	if !errors.As(err, &refusal) || strings.TrimSpace(refusal.tenantID) == "" {
		return "", false
	}
	return refusal.tenantID, true
}

// Service issues and rotates agent SVIDs.
type Service struct {
	pool *pgxpool.Pool
	// mu guards the three CA fields below. They used to be immutable after
	// Load, and a renewal therefore had no effect on a running process
	// (DPR-194). Refresh swaps them while the serving path is reading them.
	mu      sync.RWMutex
	ca      *crypto.CA // the issuing intermediate (unsealed in memory only)
	rootPEM []byte
	// prevCA is the superseded issuing intermediate during a renewal overlap
	// (DPR-177): agents still holding a leaf it signed must verify and rotate.
	// Nil when there is none, or once the old one is past its own NotAfter.
	prevCA  *x509.Certificate
	leafTTL time.Duration
	log     *slog.Logger
	now     func() time.Time

	doorMu sync.Mutex
	door   *tls.Certificate // see DoorCertificate
	doorOf *crypto.CA       // who issued it
	doorAt time.Time
}

// issuing returns a consistent snapshot of the three CA fields. Every read path
// goes through it, so a Refresh can never be observed half-applied: a caller
// cannot get the new intermediate with the old root, or sign with one chain and
// return another in the same response.
func (s *Service) issuing() (ca *crypto.CA, rootPEM []byte, prev *x509.Certificate) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ca, s.rootPEM, s.prevCA
}

// Refresh re-reads the persisted hierarchy and adopts a newly issued issuing
// intermediate. It reports whether the intermediate changed.
//
// DPR-194: `agent-ca renew` writes the new intermediate to the DATABASE, and
// nothing told a running control plane. Observed on the lab: after a successful
// renewal, `agent-ca export` returned the expected three certificates while
// every replica's own /v1/diagnostics went on reporting the SUPERSEDED window —
// so the check that had told the operator to renew kept telling them to renew,
// and the replicas kept signing new 24h identities from a certificate that was
// about to expire. The documented escape from the one-year deadline bought
// nothing until someone happened to restart the deployment.
//
// It is deliberately shaped like the revocation deny-list reload that runs
// beside it: same thirty-second cadence, and a failure keeps the working chain
// rather than dropping enrollment.
func (s *Service) Refresh(ctx context.Context) (changed bool, err error) {
	cas := store.NewAgentCA(s.pool)
	rootCert, _, err := cas.Load(ctx, "root")
	if err != nil {
		return false, err
	}
	interCert, sealedKey, err := cas.Load(ctx, "intermediate")
	if err != nil {
		return false, err
	}
	if sealedKey == "" {
		return false, fmt.Errorf("enroll: intermediate key missing (re-run agent-ca init)")
	}
	current, _, _ := s.issuing()
	if cur := current.Cert(); cur != nil && sameCertificate(cur, []byte(interCert)) {
		// Nothing was renewed. Do not unseal the key on every tick: that is an
		// envelope-key operation, and this runs twice a minute per replica.
		return false, nil
	}
	interKey, err := tenantcrypto.Open(ctx, caSealScope, sealedKey, []byte(caSealAAD))
	if err != nil {
		return false, fmt.Errorf("enroll: unseal intermediate key (is the envelope key configured?): %w", err)
	}
	ca, err := crypto.LoadCA([]byte(interCert), interKey)
	if err != nil {
		return false, err
	}
	prev := loadPreviousIntermediate(ctx, cas, s.now())
	s.mu.Lock()
	s.ca, s.rootPEM, s.prevCA = ca, []byte(rootCert), prev
	s.mu.Unlock()
	if cert := ca.Cert(); cert != nil {
		s.log.Info("agent CA intermediate adopted after renewal",
			"not_after", cert.NotAfter.UTC().Format(time.RFC3339),
			"serial", cert.SerialNumber.String(),
			"overlap_until", overlapUntil(prev))
	}
	return true, nil
}

// sameCertificate reports whether pem encodes the certificate cert. Compared on
// the DER bytes rather than the serial: a serial is unique per issuer by
// convention, and this is the guard that decides whether to unseal a key.
func sameCertificate(cert *x509.Certificate, pemBytes []byte) bool {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false
	}
	return bytes.Equal(cert.Raw, block.Bytes)
}

func overlapUntil(prev *x509.Certificate) string {
	if prev == nil {
		return "none"
	}
	return prev.NotAfter.UTC().Format(time.RFC3339)
}

// InitCA generates the hierarchy ONCE: root (10y) → intermediate (1y). The
// intermediate key is sealed via tenantcrypto before storage; the ROOT key is
// returned to the caller for offline custody and never persisted. Refuses to
// overwrite an existing hierarchy.
// sealCAKey seals the agent-CA intermediate key and REFUSES a plaintext result
// (KEYS-003). tenantcrypto.Seal returns the input UNCHANGED (no scheme prefix)
// when no envelope key is configured (keyless dev); the CA-forging intermediate
// key is far too sensitive for that passthrough, so persisting a
// non-scheme-prefixed value is refused — `agent-ca init` must run with a
// configured envelope key. Fail closed.
func sealCAKey(ctx context.Context, interKey []byte) (string, error) {
	sealed, err := tenantcrypto.Seal(ctx, caSealScope, interKey, []byte(caSealAAD))
	if err != nil {
		return "", fmt.Errorf("enroll: seal intermediate key: %w", err)
	}
	if !tenantcrypto.HasScheme(sealed) {
		return "", errors.New("enroll: refusing to persist the agent-CA intermediate key as plaintext — configure an envelope key (PROBECTL_ENVELOPE_KEY / BYOK) before `agent-ca init`")
	}
	return sealed, nil
}

// CAInitialized reports whether the agent CA hierarchy already exists, so a
// repeatable bootstrap can tell "already done" from "failed" without asking
// InitCA to overwrite anything (DPR-136).
func CAInitialized(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	_, _, err := store.NewAgentCA(pool).Load(ctx, "root")
	if err == nil {
		return true, nil
	}
	if errors.Is(err, store.ErrAgentCANotInitialized) {
		return false, nil
	}
	return false, err
}

func InitCA(ctx context.Context, pool *pgxpool.Pool) (rootKeyPEM []byte, err error) {
	return InitCAFor(ctx, pool, 1)
}

// InitCAFor is InitCA with an issuing intermediate that lives for years. One year
// is right where somebody holds the root key offline and renews with it. An
// installation that nobody looks after has nobody to do that: its agents would
// all stop on one day (DPR-177).
func InitCAFor(ctx context.Context, pool *pgxpool.Pool, years int) (rootKeyPEM []byte, err error) {
	cas := store.NewAgentCA(pool)
	if _, _, err := cas.Load(ctx, "root"); err == nil {
		return nil, fmt.Errorf("enroll: agent CA already initialized (refusing to overwrite the trust root)")
	} else if !errors.Is(err, store.ErrAgentCANotInitialized) {
		return nil, err
	}
	root, err := crypto.GenerateRootCA(rootCN, 10*365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	inter, err := root.IssueIntermediate(interCN, time.Duration(years)*365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	interKey, err := inter.KeyPEM()
	if err != nil {
		return nil, err
	}
	sealed, err := sealCAKey(ctx, interKey)
	if err != nil {
		return nil, err
	}
	if err := cas.Save(ctx, "root", string(root.CertPEM()), ""); err != nil {
		return nil, err
	}
	if err := cas.Save(ctx, "intermediate", string(inter.CertPEM()), sealed); err != nil {
		return nil, err
	}
	rootKey, err := root.KeyPEM()
	if err != nil {
		return nil, err
	}
	return rootKey, nil
}

// previousIntermediate is where a superseded issuing intermediate is kept until
// its own NotAfter, so agents still holding a leaf it signed can verify and
// rotate their way onto the new one.
const previousIntermediate = "intermediate_previous"

// RenewIntermediate mints a NEW issuing intermediate from the offline root and
// supersedes the current one, keeping the old certificate until it expires.
//
// DPR-177: the shipped intermediate lives one year and the root that can
// replace it is deliberately offline, so the deployment cannot renew itself —
// and there was no command for an operator to do it either. A year after
// `agent-ca init`, enrollment and rotation refuse, and the fleet stops within
// one SVID lifetime. The root key is supplied by the operator for this one
// call and is never persisted, exactly as at init.
//
// The overlap is what makes this safe to run at any time: every agent still
// holding a leaf signed by the previous intermediate keeps verifying, and its
// normal rotation moves it onto the new chain. Nothing has to be re-enrolled.
func RenewIntermediate(ctx context.Context, pool *pgxpool.Pool, rootKeyPEM []byte, ttl time.Duration) (notAfter time.Time, err error) {
	if ttl <= 0 {
		ttl = 365 * 24 * time.Hour
	}
	cas := store.NewAgentCA(pool)
	rootCertPEM, _, err := cas.Load(ctx, "root")
	if err != nil {
		return time.Time{}, err
	}
	root, err := crypto.LoadCA([]byte(rootCertPEM), rootKeyPEM)
	if err != nil {
		// A mismatched key fails HERE, before anything is written: the operator
		// brought the wrong file, which is a far more likely accident than a
		// corrupted store.
		return time.Time{}, fmt.Errorf("enroll: the supplied root key does not open this deployment's root CA: %w", err)
	}
	current, _, err := cas.Load(ctx, "intermediate")
	if err != nil {
		return time.Time{}, err
	}
	inter, err := root.IssueIntermediate(interCN, ttl)
	if err != nil {
		return time.Time{}, err
	}
	interKey, err := inter.KeyPEM()
	if err != nil {
		return time.Time{}, err
	}
	sealed, err := sealCAKey(ctx, interKey)
	if err != nil {
		return time.Time{}, err
	}
	// Previous first: if the process dies between the two writes, the worst
	// state is a deployment that trusts one chain twice, never one that has
	// dropped the chain its agents are still using.
	if err := cas.Save(ctx, previousIntermediate, current, ""); err != nil {
		return time.Time{}, err
	}
	if err := cas.Save(ctx, "intermediate", string(inter.CertPEM()), sealed); err != nil {
		return time.Time{}, err
	}
	return inter.Cert().NotAfter, nil
}

// loadPreviousIntermediate returns the superseded issuing certificate while it
// is still inside its own validity, and nothing once it is not: an expired
// intermediate in the verification pool would keep vouching for leaves that
// should no longer verify.
func loadPreviousIntermediate(ctx context.Context, cas store.AgentCA, now time.Time) *x509.Certificate {
	certPEM, _, err := cas.Load(ctx, previousIntermediate)
	if err != nil || certPEM == "" {
		return nil
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !now.Before(cert.NotAfter) {
		return nil
	}
	return cert
}

// Load builds the service from the persisted hierarchy (unsealing the
// intermediate key through tenantcrypto). store.ErrAgentCANotInitialized
// tells the caller enrollment is not configured yet.
func Load(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) (*Service, error) {
	cas := store.NewAgentCA(pool)
	rootCert, _, err := cas.Load(ctx, "root")
	if err != nil {
		return nil, err
	}
	interCert, sealedKey, err := cas.Load(ctx, "intermediate")
	if err != nil {
		return nil, err
	}
	if sealedKey == "" {
		return nil, fmt.Errorf("enroll: intermediate key missing (re-run agent-ca init)")
	}
	interKey, err := tenantcrypto.Open(ctx, caSealScope, sealedKey, []byte(caSealAAD))
	if err != nil {
		return nil, fmt.Errorf("enroll: unseal intermediate key (is the envelope key configured?): %w", err)
	}
	ca, err := crypto.LoadCA([]byte(interCert), interKey)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{pool: pool, ca: ca, rootPEM: []byte(rootCert),
		prevCA:  loadPreviousIntermediate(ctx, cas, time.Now()),
		leafTTL: DefaultLeafTTL, log: log, now: time.Now}, nil
}

// IssuingWindow reports when the issuing intermediate was signed and when it
// stops signing.
//
// DPR-177: the intermediate that signs every agent SVID lives ONE YEAR, the
// root that could replace it is deliberately offline, and nothing anywhere
// watched the date. A year after `agent-ca init` every rotation and every
// enrollment starts failing, and the whole fleet is gone within one SVID
// lifetime — silently, because an agent keeps working until its own leaf
// expires. A deployment cannot be asked to remember a date nobody shows it.
func (s *Service) IssuingWindow() (notBefore, notAfter time.Time) {
	ca, _, _ := s.issuing()
	cert := ca.Cert()
	if cert == nil {
		return time.Time{}, time.Time{}
	}
	return cert.NotBefore, cert.NotAfter
}

// DoorCertificate is what the control plane shows to an agent that does not trust the certificate that
// everybody gets (crypto.AgentDoorName). It is made in memory, by the intermediate that issues identities
// now, and made anew each day.
func (s *Service) DoorCertificate() (*tls.Certificate, error) {
	ca, _, _ := s.issuing()
	s.doorMu.Lock()
	defer s.doorMu.Unlock()
	now := s.now()
	if s.door != nil && s.doorOf == ca && now.Sub(s.doorAt).Abs() < 24*time.Hour {
		return s.door, nil
	}
	door, err := ca.AgentDoorCertificate()
	if err != nil {
		return nil, err
	}
	s.door, s.doorOf, s.doorAt = door, ca, now
	return door, nil
}

// Bundle is the trust bundle transports verify against (root + intermediate,
// plus the superseded intermediate while it is still inside its own validity —
// DPR-177, so a renewal never orphans an agent mid-rotation).
func (s *Service) Bundle() []byte {
	ca, rootPEM, prev := s.issuing()
	out := append(append([]byte{}, rootPEM...), ca.CertPEM()...)
	if prev != nil && s.now().Before(prev.NotAfter) {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: prev.Raw})...)
	}
	return out
}

// PublicBundle returns the agent CA trust bundle — the root + intermediate
// CERTIFICATES, i.e. the public trust anchor a verifier needs (notably the
// control plane's agent gRPC client-CA pool, PROBECTL_AGENT_TLS_CA_FILE).
// Unlike Load it never unseals the intermediate KEY, so it needs no envelope
// key and can export the public CA on any host with database access. Returns
// store.ErrAgentCANotInitialized when the CA has not been created yet.
func PublicBundle(ctx context.Context, pool *pgxpool.Pool) ([]byte, error) {
	cas := store.NewAgentCA(pool)
	rootCert, _, err := cas.Load(ctx, "root")
	if err != nil {
		return nil, err
	}
	interCert, _, err := cas.Load(ctx, "intermediate")
	if err != nil {
		return nil, err
	}
	out := rootCert + interCert
	// DPR-177: a renewal overlap has TWO valid issuing certificates, and this
	// bundle is what the agent gRPC listener verifies clients against. Leaving
	// the superseded one out would refuse every agent that has not rotated yet.
	if prev := loadPreviousIntermediate(ctx, cas, time.Now()); prev != nil {
		out += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: prev.Raw}))
	}
	return []byte(out), nil
}

// MintToken creates a one-time join token for a tenant (operator path,
// audited by the caller). Returns the DISPLAY token — shown once, never
// stored (only its hash is).
func (s *Service) MintToken(ctx context.Context, tenantID, agentID, name, createdBy string, ttl time.Duration) (display, id string, err error) {
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var mintErr error
		display, id, mintErr = s.MintTokenScoped(ctx, sc, agentID, name, createdBy, ttl)
		return mintErr
	})
	if err != nil {
		return "", "", err
	}
	return display, id, nil
}

// MintTokenScoped creates the one-time secret and its database hash in a
// caller-owned tenant transaction. The CLI uses it to include both audit
// receipts before a token becomes live or the secret is shown.
func (s *Service) MintTokenScoped(ctx context.Context, sc tenancy.Scope, agentID, name, createdBy string, ttl time.Duration) (display, id string, err error) {
	ttl, err = EffectiveTokenTTL(ttl)
	if err != nil {
		return "", "", err
	}
	raw, err := crypto.Random(32)
	if err != nil {
		return "", "", err
	}
	display = "pjt_" + hex.EncodeToString(raw)
	id, err = store.NewEnrollTokens(s.pool).CreateScoped(ctx, sc, agentID, name, createdBy,
		crypto.Hash([]byte(display)), ttl)
	if err != nil {
		return "", "", err
	}
	return display, id, nil
}

// Request is the pre-identity bootstrap call.
type Request struct {
	Token    string `json:"token"`
	CSRPEM   string `json:"csr_pem"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	// Both join-token variants authenticate with the one-time token.
	// join-token-bound also requires the tenant assertion to match.
	Attestor       string `json:"attestor,omitempty"`
	ExpectedTenant string `json:"expected_tenant,omitempty"`
}

// Identity is an issued SVID + its trust context.
type Identity struct {
	CertPEM  string    `json:"cert_pem"`  // leaf + intermediate (chain)
	CABundle string    `json:"ca_bundle"` // root + intermediate (trust anchors)
	SPIFFEID string    `json:"spiffe_id"`
	TenantID string    `json:"tenant_id"`
	AgentID  string    `json:"agent_id"`
	Plane    string    `json:"plane"`
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
	// TestSyncPublicKey is the deployment's test-bundle public key (PEM), set
	// by the enrollment handler when central test distribution is configured
	// (G9, D-41). The agent stores it as testsync.pub and verifies every pulled
	// test bundle with it. It travels over the same token-authenticated,
	// CA-verified exchange as the SVID.
	TestSyncPublicKey string `json:"testsync_public_key,omitempty"`
}

// Issued is one issuance as its audit record sees it. SPIFFEID, Serial and
// NotAfter are empty for a collector registered without a certificate.
type Issued struct {
	TenantID, AgentID, Plane string
	SPIFFEID, Serial         string
	NotAfter                 time.Time
}

// AuditFunc writes an issuance's audit record inside the transaction that
// makes the issuance real, so the spent token, the identity and the record are
// saved together or not at all. Only tests pass nil.
type AuditFunc func(ctx context.Context, sc tenancy.Scope, issued Issued) error

// ErrAuditFailed means the audit record could not be written, so nothing was
// issued and the join token is still good.
var ErrAuditFailed = errors.New("enroll: the audit record could not be written")

func (f AuditFunc) record(ctx context.Context, sc tenancy.Scope, issued Issued) error {
	if f == nil {
		return nil
	}
	if err := f(ctx, sc, issued); err != nil {
		return fmt.Errorf("%w: %w", ErrAuditFailed, err)
	}
	return nil
}

// spendFunc uses up the join token inside the issuing transaction.
type spendFunc func(ctx context.Context, sc tenancy.Scope) error

func (s *Service) spendToken(token, hostname string) spendFunc {
	return func(ctx context.Context, sc tenancy.Scope) error {
		err := store.NewEnrollTokens(s.pool).SpendScoped(ctx, sc, crypto.Hash([]byte(token)), hostname)
		if errors.Is(err, store.ErrEnrollTokenInvalid) {
			return ErrInvalidToken
		}
		return err
	}
}

// Enroll consumes a join token and issues the first SVID. The tenant comes
// ONLY from the token; the agent id comes from the token's pin or is
// assigned here. The agent is registered in the tenant's registry, so the
// Sprint 4 binding immediately vouches for the pair.
func (s *Service) Enroll(ctx context.Context, req Request, audit AuditFunc) (*Identity, error) {
	switch req.Attestor {
	case "", "join-token":
		if req.ExpectedTenant != "" {
			return nil, ErrInvalidToken
		}
	case "join-token-bound":
		if req.ExpectedTenant == "" {
			return nil, ErrInvalidToken
		}
	default:
		return nil, ErrInvalidToken
	}
	if !strings.HasPrefix(req.Token, "pjt_") {
		return nil, ErrInvalidToken
	}
	hostname := strings.TrimSpace(req.Hostname)

	tenantID, pinned, err := store.NewEnrollTokens(s.pool).Lookup(ctx, crypto.Hash([]byte(req.Token)), req.ExpectedTenant)
	if err != nil {
		if errors.Is(err, store.ErrEnrollTokenInvalid) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	agentID := pinned
	if agentID == "" {
		agentID, err = newAgentID()
		if err != nil {
			return nil, err
		}
	} else if revoked, rerr := store.NewAgentIdentities(s.pool).IsAgentRevoked(ctx, tenantID, agentID); rerr != nil {
		return nil, rerr
	} else if revoked {
		return nil, refuseTenant(tenantID, ErrRevoked) // a revoked identity cannot be re-enrolled (WIRE-003)
	}
	return s.issue(ctx, issuance{
		tenantID: tenantID, agentID: agentID, hostname: hostname, version: req.Version,
		csrPEM: req.CSRPEM, plane: "agent",
		spend: s.spendToken(req.Token, hostname), audit: audit,
	})
}

// CollectorIdentity is what a bus collector gets from registration: a UUID
// agent id and its tenant to stamp on records. BMP/eBPF may receive their
// existing plane SVID; plane=entity returns an additional evidence-only SVID
// for an already registered, pinned agent without changing its bus identity.
type CollectorIdentity struct {
	TenantID string    `json:"tenant_id"`
	AgentID  string    `json:"agent_id"`
	Plane    string    `json:"plane"`
	SVID     *Identity `json:"svid,omitempty"`
}

// RegisterCollector registers bus-publishing BGP, eBPF, flow, device and
// endpoint collectors (ARCH-011), or uses plane=entity with a pinned token
// and CSR to add a restricted evidence SVID to an existing collector. It
// consumes a one-time tenant-bound token. Bus planes mint an agent registry ID
// to stamp on raw records; BMP/eBPF can also receive their own plane SVID.
func (s *Service) RegisterCollector(ctx context.Context, token, hostname, plane, csrPEM string, audit AuditFunc) (*CollectorIdentity, error) {
	if !strings.HasPrefix(token, "pjt_") {
		return nil, ErrInvalidToken
	}
	hostname = strings.TrimSpace(hostname)
	plane, err := NormalizeCollectorPlane(plane)
	if err != nil {
		return nil, err
	}
	if (plane == "bmp" || plane == "entity") && strings.TrimSpace(csrPEM) == "" {
		return nil, ErrBadCSR
	}
	tenantID, pinned, err := store.NewEnrollTokens(s.pool).Lookup(ctx, crypto.Hash([]byte(token)), "")
	if err != nil {
		if errors.Is(err, store.ErrEnrollTokenInvalid) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	return s.registerCollector(ctx, collectorRequest{
		tenantID: tenantID, pinned: pinned, hostname: hostname, plane: plane, csrPEM: csrPEM,
		spend: s.spendToken(token, hostname), audit: audit,
	})
}

// RegisterCollectorForTenant is the authenticated tenant-admin path. The
// expectedTenantID comes from the caller's principal, not from the token. The
// token is read and spent in that tenant's scope, so a stolen token from
// another tenant cannot be burned or used to create a foreign registry row.
func (s *Service) RegisterCollectorForTenant(ctx context.Context, expectedTenantID, token, hostname, plane, csrPEM string, audit AuditFunc) (*CollectorIdentity, error) {
	if !strings.HasPrefix(token, "pjt_") {
		return nil, ErrInvalidToken
	}
	expectedTenantID = strings.TrimSpace(expectedTenantID)
	if expectedTenantID == "" {
		return nil, tenancy.ErrNoTenant
	}
	hostname = strings.TrimSpace(hostname)
	plane, err := NormalizeCollectorPlane(plane)
	if err != nil {
		return nil, err
	}
	if (plane == "bmp" || plane == "entity") && strings.TrimSpace(csrPEM) == "" {
		return nil, ErrBadCSR
	}
	pinned, err := store.NewEnrollTokens(s.pool).LookupForTenant(ctx, expectedTenantID, crypto.Hash([]byte(token)))
	if err != nil {
		if errors.Is(err, store.ErrEnrollTokenInvalid) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	return s.registerCollector(ctx, collectorRequest{
		tenantID: expectedTenantID, pinned: pinned, hostname: hostname, plane: plane, csrPEM: csrPEM,
		spend: s.spendToken(token, hostname), audit: audit,
	})
}

// CollectorAuditAction names what a collector registration did: an evidence
// certificate is an extra credential for an agent that already exists.
func CollectorAuditAction(plane string) string {
	if plane == "entity" {
		return "collector.evidence_svid_issued"
	}
	return "collector.registered"
}

// NormalizeCollectorPlane returns the canonical bus-collector plane name.
func NormalizeCollectorPlane(plane string) (string, error) {
	plane = strings.ToLower(strings.TrimSpace(plane))
	switch plane {
	case "bgp", "bmp", "flow", "device", "ebpf", "endpoint", "entity":
		return plane, nil
	default:
		return "", ErrInvalidCollectorPlane
	}
}

// collectorRequest is one collector registration after its token was read.
type collectorRequest struct {
	tenantID, pinned, hostname, plane, csrPEM string
	spend                                     spendFunc
	audit                                     AuditFunc
}

func (s *Service) registerCollector(ctx context.Context, req collectorRequest) (*CollectorIdentity, error) {
	tenantID, pinned, hostname, plane := req.tenantID, req.pinned, req.hostname, req.plane
	if plane == "entity" {
		// This is an ADDITIONAL credential for an already enrolled collector or
		// path agent. Requiring a pinned one-use token keeps it on the original
		// agent ID without minting a new bus producer or consuming another quota
		// slot. A multi-VRF collector uses separate registered IDs (D-180).
		if pinned == "" {
			return nil, ErrEvidencePinRequired
		}
		var agent *store.Agent
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				var lookupErr error
				agent, lookupErr = (store.Agents{}).Get(ctx, sc, pinned)
				return lookupErr
			})
		if err != nil || agent == nil {
			return nil, ErrEvidencePinRequired
		}
		if revoked, rerr := store.NewAgentIdentities(s.pool).IsAgentRevoked(ctx, tenantID, pinned); rerr != nil {
			return nil, rerr
		} else if revoked || agent.Status == "revoked" {
			return nil, refuseTenant(tenantID, ErrRevoked)
		}
		svid, err := s.issue(ctx, issuance{
			tenantID: tenantID, agentID: pinned, hostname: hostname, csrPEM: req.csrPEM, plane: "entity",
			spend: req.spend, audit: req.audit,
		})
		if err != nil {
			return nil, err
		}
		return &CollectorIdentity{TenantID: tenantID, AgentID: pinned,
			Plane: "entity", SVID: svid}, nil
	}
	agentID := pinned
	if agentID == "" {
		var err error
		if agentID, err = newAgentID(); err != nil {
			return nil, err
		}
	} else if revoked, rerr := store.NewAgentIdentities(s.pool).IsAgentRevoked(ctx, tenantID, agentID); rerr != nil {
		return nil, rerr
	} else if revoked {
		return nil, refuseTenant(tenantID, ErrRevoked)
	}
	if plane == "bmp" {
		// DPR-356: a BMP router is a metered agent like every other collector
		// (DPR-081); this branch issued its certificate without asking.
		if err := s.checkCollectorQuota(ctx, tenantID, pinned); err != nil {
			return nil, err
		}
		svid, err := s.issueCollector(ctx, req, agentID)
		if err != nil {
			return nil, err
		}
		s.log.Info("bmp router registered",
			"tenant_id", tenantID, "agent_id", agentID, "plane", plane, "hostname", hostname)
		return &CollectorIdentity{
			TenantID: tenantID,
			AgentID:  agentID,
			Plane:    plane,
			SVID:     svid,
		}, nil
	}
	if plane == "ebpf" && strings.TrimSpace(req.csrPEM) != "" {
		return s.registerEBPFCollectorWithSVID(ctx, req, agentID)
	}
	spiffe := crypto.AgentSPIFFEID(tenantID, agentID)
	name := hostname
	if name == "" {
		name = agentID
	}
	caps := []string{"collector", plane}
	// DPR-081: a collector is a metered agent. The gRPC registration path
	// consulted the quota seam; this path minted a fresh identity every time
	// and never did, so an MSP tenant capped at five agents ran twelve.
	if err := s.checkCollectorQuota(ctx, tenantID, pinned); err != nil {
		return nil, err
	}
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			if e := req.spend(ctx, sc); e != nil {
				return e
			}
			// It is registered, and nobody has heard from it yet. Its first telemetry makes it online. A
			// collector that nobody ever started used to go "offline" after five minutes and raise an alert.
			if _, e := (store.Agents{}).Reserve(ctx, sc, agentID, name, hostname, "", spiffe, caps); e != nil {
				return e
			}
			if e := (store.Agents{}).MarkCollector(ctx, sc, agentID, plane); e != nil {
				return e
			}
			return req.audit.record(ctx, sc, Issued{TenantID: tenantID, AgentID: agentID, Plane: plane})
		})
	if err != nil {
		return nil, err
	}
	s.log.Info("bus collector registered",
		"tenant_id", tenantID, "agent_id", agentID, "plane", plane, "hostname", hostname)
	return &CollectorIdentity{TenantID: tenantID, AgentID: agentID, Plane: plane}, nil
}

// issueCollector issues a collector-plane SVID and records the plane on the
// registry row in the same transaction.
func (s *Service) issueCollector(ctx context.Context, req collectorRequest, agentID string) (*Identity, error) {
	return s.issue(ctx, issuance{
		tenantID: req.tenantID, agentID: agentID, hostname: req.hostname, csrPEM: req.csrPEM,
		plane: req.plane, capabilities: []string{"collector", req.plane}, collector: true,
		spend: req.spend, audit: req.audit,
	})
}

// registerEBPFCollectorWithSVID registers an eBPF collector that also wants
// the mTLS agent channel (D-43 refinement 3: the tenant's L7 redaction floor is
// delivered over the agent gRPC service, and the collector reports its capture
// posture there). The SVID is an eBPF-collector-plane identity (spiffe://.../ebpf/<id>, D-43 S9) bound to the collector's
// own agent_id, so the records it publishes and the policy it fetches name the
// same registry row; the private key never leaves the collector host (the CSR
// is signed, the key is not sent). Metered like every collector (DPR-081).
func (s *Service) registerEBPFCollectorWithSVID(ctx context.Context, req collectorRequest, agentID string) (*CollectorIdentity, error) {
	if err := s.checkCollectorQuota(ctx, req.tenantID, req.pinned); err != nil {
		return nil, err
	}
	svid, err := s.issueCollector(ctx, req, agentID)
	if err != nil {
		return nil, err
	}
	s.log.Info("ebpf collector registered with an agent-channel SVID",
		"tenant_id", req.tenantID, "agent_id", agentID, "hostname", req.hostname)
	return &CollectorIdentity{TenantID: req.tenantID, AgentID: agentID, Plane: "ebpf", SVID: svid}, nil
}

// checkCollectorQuota charges only a new collector row. A pinned token can
// renew the same tenant's existing row at the cap; a foreign or absent ID is
// never an exemption. The lookup runs inside tenant storage scope, above the
// commercial quota gate (docs/guardrails.md G7-1).
func (s *Service) checkCollectorQuota(ctx context.Context, tenantID, pinned string) error {
	if pinned != "" {
		var existing bool
		err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				var status string
				err := sc.Q.QueryRow(ctx, `SELECT status FROM agents WHERE tenant_id=$1 AND id=$2`, tenantID, pinned).Scan(&status)
				if errors.Is(err, pgx.ErrNoRows) {
					return nil
				}
				if err != nil {
					return err
				}
				if status == "revoked" {
					return refuseTenant(tenantID, ErrRevoked)
				}
				existing = true
				return nil
			})
		if err != nil {
			return err
		}
		if existing {
			return nil
		}
	}
	if qerr := usage.AllowCreate(ctx, tenantID, usage.MeterAgents); qerr != nil {
		return fmt.Errorf("%w: %v", ErrQuotaExceeded, qerr)
	}
	return nil
}

// newAgentID mints a random v4 UUID for an agent. The agents registry keys on
// a uuid column (migrations/0006), so the id must be a UUID — not the old
// "agent-<hex>" form. No external uuid dependency: 16 crypto-random bytes with
// the version (4) and variant (10x) bits set, formatted canonically.
func newAgentID() (string, error) {
	b, err := crypto.Random(16)
	if err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// RotateRequest re-issues an identity over proof of the CURRENT one: the
// presented cert must chain to OUR hierarchy, be time-valid, have an issued
// serial on record, and the CSR must be signed by the presented cert's key
// (possession). Identity never changes on rotation.
type RotateRequest struct {
	CertPEM  string `json:"cert_pem"` // the CURRENT leaf
	CSRPEM   string `json:"csr_pem"`  // for the NEW key
	ProofHex string `json:"proof"`    // hex ECDSA sig over CSRPEM by the CURRENT key
}

// Rotate verifies the current identity and issues a fresh SVID for it. When the
// audit record cannot be written the rotation fails and the current identity
// stays good, so the agent simply tries again.
func (s *Service) Rotate(ctx context.Context, req RotateRequest, audit AuditFunc) (*Identity, error) {
	block, _ := pem.Decode([]byte(req.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, ErrNotOurs
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrNotOurs
	}
	// Chain: leaf → intermediate → root, time-valid, client-auth. One snapshot
	// for the whole verification, so a Refresh mid-request cannot mix chains.
	rotateCA, rotateRoot, rotatePrev := s.issuing()
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rotateRoot) {
		return nil, fmt.Errorf("enroll: root bundle unreadable")
	}
	inters.AddCert(rotateCA.Cert())
	// DPR-177: during a renewal overlap the presented leaf may still be signed
	// by the superseded intermediate. Rotation is precisely how such an agent
	// moves onto the new chain, so refusing it here would strand every agent
	// that had not rotated in the minutes before the renewal.
	if rotatePrev != nil && s.now().Before(rotatePrev.NotAfter) {
		inters.AddCert(rotatePrev)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inters, CurrentTime: s.now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, ErrNotOurs
	}
	id, err := crypto.RegisteredSPIFFEIDFromCert(cert)
	if err != nil {
		return nil, ErrNotOurs
	}
	// Possession: the CSR for the NEW key is signed by the CURRENT key.
	proof, err := hex.DecodeString(req.ProofHex)
	if err != nil || crypto.ECDSAVerifyCert(cert, []byte(req.CSRPEM), proof) != nil {
		return nil, refuseTenant(id.TenantID, ErrInvalidProof)
	}
	// Revocation (Sprint 12): a revoked identity cannot rotate its way back.
	if revoked, rerr := store.NewAgentIdentities(s.pool).IsAgentRevoked(ctx, id.TenantID, id.AgentID); rerr != nil {
		return nil, rerr
	} else if revoked {
		return nil, refuseTenant(id.TenantID, ErrRevoked)
	}
	// Provenance: the serial must be one WE issued for this identity.
	oldSerial := cert.SerialNumber.Text(16)
	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id.TenantID)), s.pool,
		func(ctx context.Context, _ tenancy.Scope) error {
			known, kerr := store.NewAgentIdentities(s.pool).KnownSerial(ctx, id.TenantID, id.AgentID, oldSerial)
			if kerr != nil {
				return kerr
			}
			if !known {
				return ErrNotOurs
			}
			return nil
		})
	if err != nil {
		if errors.Is(err, ErrNotOurs) {
			return nil, refuseTenant(id.TenantID, ErrNotOurs)
		}
		return nil, err
	}
	used, err := store.NewAgentIdentities(s.pool).RotationUsed(ctx, id.TenantID, id.AgentID, oldSerial)
	if err != nil {
		return nil, err
	}
	if used {
		return nil, refuseTenant(id.TenantID, ErrRotationUsed)
	}
	return s.issue(ctx, issuance{
		tenantID: id.TenantID, agentID: id.AgentID, hostname: cert.Subject.CommonName,
		csrPEM: req.CSRPEM, plane: id.Plane, rotatedFrom: oldSerial, audit: audit,
	})
}

// issuance is one SVID to issue.
type issuance struct {
	tenantID, agentID, hostname, version, csrPEM, plane string
	capabilities                                        []string
	rotatedFrom                                         string // the serial this one replaces
	collector                                           bool   // mark the registry row as a collector of plane
	spend                                               spendFunc
	audit                                               AuditFunc
}

// issue signs the CSR for (tenant, agent) and, in one transaction, spends the
// join token, records the identity, reserves the agent on first issuance so the
// Sprint 4 binding vouches for it, and writes the audit record. Reserve
// deliberately does not claim an operational connection; the authenticated
// mTLS Register RPC owns that transition.
func (s *Service) issue(ctx context.Context, in issuance) (*Identity, error) {
	tenantID, agentID, plane, rotatedFrom := in.tenantID, in.agentID, in.plane, in.rotatedFrom
	var spiffe string
	switch plane {
	case "", "agent":
		plane = "agent"
		spiffe = crypto.AgentSPIFFEID(tenantID, agentID)
	case "bmp":
		spiffe = crypto.BMPSPIFFEID(tenantID, agentID)
	case "ebpf":
		// D-43 S9: the eBPF collector's own plane — the agent listener
		// admits it to the L7 policy calls only.
		spiffe = crypto.EBPFSPIFFEID(tenantID, agentID)
	case "entity":
		// D-179: this credential reaches only the bounded identity-evidence
		// RPC. It cannot register, stream results or fetch L7 policy.
		spiffe = crypto.EntitySPIFFEID(tenantID, agentID)
	default:
		return nil, refuseTenant(tenantID, ErrInvalidCollectorPlane)
	}
	// One snapshot: the leaf, the intermediate appended to it, and the bundle
	// returned beside it must all come from the SAME chain, or an agent can be
	// handed a leaf whose issuer is missing from its own bundle.
	issuingCA, _, _ := s.issuing()
	leafPEM, serial, err := issuingCA.SignCSR([]byte(in.csrPEM), spiffe, s.leafTTL)
	if err != nil {
		return nil, refuseTenant(tenantID, fmt.Errorf("%w: %v", ErrBadCSR, err))
	}
	serialHex := serial.Text(16)
	notAfter := s.now().Add(s.leafTTL)

	err = tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool,
		func(ctx context.Context, sc tenancy.Scope) error {
			if in.spend != nil {
				if err := in.spend(ctx, sc); err != nil {
					return err
				}
			}
			if rotatedFrom != "" {
				available, err := store.NewAgentIdentities(s.pool).LockRotationSource(ctx, sc, tenantID, agentID, rotatedFrom)
				if err != nil {
					return err
				}
				if !available {
					return ErrRotationUsed
				}
			}
			if plane == "entity" {
				// Registration was checked before CSR signing. Lock and recheck
				// the collector here so a concurrent DELETE cannot leave a fresh
				// evidence SVID behind for a missing agent ID
				// (docs/guardrails.md G7-1, G7-4).
				var status string
				err := sc.Q.QueryRow(ctx, `SELECT status FROM agents
					WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenantID, agentID).Scan(&status)
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrEvidencePinRequired
				}
				if err != nil {
					return err
				}
				if status == "revoked" {
					return ErrRevoked
				}
			}
			if err := store.NewAgentIdentities(s.pool).RecordScoped(ctx, sc, tenantID, agentID, spiffe, serialHex, notAfter, rotatedFrom); err != nil {
				return err
			}
			if rotatedFrom == "" && plane != "entity" {
				if err := s.reserve(ctx, sc, in, spiffe); err != nil {
					return err
				}
			}
			return in.audit.record(ctx, sc, Issued{
				TenantID: tenantID, AgentID: agentID, Plane: plane,
				SPIFFEID: spiffe, Serial: serialHex, NotAfter: notAfter,
			})
		})
	if err != nil {
		if errors.Is(err, ErrRotationUsed) {
			return nil, refuseTenant(tenantID, ErrRotationUsed)
		}
		return nil, err
	}
	action := "enrolled"
	if rotatedFrom != "" {
		action = "rotated"
	}
	s.log.Info("agent SVID "+action,
		"tenant_id", tenantID, "agent_id", agentID, "serial", serialHex,
		"plane", plane, "not_after", notAfter.UTC().Format(time.RFC3339), "rotated_from", rotatedFrom)

	chain := append(append([]byte{}, leafPEM...), issuingCA.CertPEM()...)
	return &Identity{
		CertPEM: string(chain), CABundle: string(s.Bundle()),
		SPIFFEID: spiffe, TenantID: tenantID, AgentID: agentID,
		Plane: plane, Serial: serialHex, NotAfter: notAfter,
	}, nil
}

// reserve gives a first issuance its registry row, and a collector its plane.
func (s *Service) reserve(ctx context.Context, sc tenancy.Scope, in issuance, spiffe string) error {
	name := in.hostname
	if name == "" {
		name = in.agentID
	}
	_, err := (store.Agents{}).Reserve(ctx, sc, in.agentID, name, in.hostname, in.version, spiffe, in.capabilities)
	if domainErr, ok := apierror.As(err); ok && domainErr.Kind == apierror.KindConflict {
		// CRY-09: distinct agents may enroll from hosts that share a hostname, so
		// the default (hostname) name can collide. Disambiguate with a short
		// agent-id suffix and retry once; ON CONFLICT(id) keeps a same-agent
		// re-enroll idempotent, and the savepoint in Reserve kept the tx alive.
		_, err = (store.Agents{}).Reserve(ctx, sc, in.agentID, store.DisambiguateAgentName(name, in.agentID), in.hostname, in.version, spiffe, in.capabilities)
	}
	if err != nil || !in.collector {
		return err
	}
	return (store.Agents{}).MarkCollector(ctx, sc, in.agentID, in.plane)
}

// RevokeWithAudit stamps every identity of (tenant, agent) revoked, returns the
// material for the LIVE handshake deny-list, and blocks future issuance for
// the id (Sprint 12, WIRE-003 residual). The caller's audit receipts are
// appended before the revocation commits; the caller feeds the live list.
func (s *Service) RevokeWithAudit(ctx context.Context, tenantID, agentID, revokedBy string, appendAudit func(context.Context, tenancy.Scope, []string, string) error) (serials []string, spiffeID string, err error) {
	serials, spiffeID, err = store.NewAgentIdentities(s.pool).RevokeAgentWithAudit(ctx, tenantID, agentID, revokedBy, appendAudit)
	if err != nil {
		return nil, "", err
	}
	s.log.Warn("agent identity REVOKED — handshakes refuse it from the next connection",
		"tenant_id", tenantID, "agent_id", agentID, "live_serials", len(serials), "revoked_by", revokedBy)
	return serials, spiffeID, nil
}

// ListRevoked returns the persisted deny-list (boot reload + refresh).
func (s *Service) ListRevoked(ctx context.Context) (serials, spiffeIDs []string, err error) {
	return store.NewAgentIdentities(s.pool).ListRevoked(ctx)
}
