// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package secrets is the S41 (F31) secret-backend integration: device/source/
// integration credentials resolve from enterprise secret stores instead of
// living in config files or long-lived env plaintext.
//
// # The contract
//
// A credential VALUE anywhere probectl accepts one may be a secret REFERENCE:
//
//	env:NAME                                 process environment
//	vault:<mount>/<path>#<field>             HashiCorp Vault KV v2
//	cyberark:<query>                         CyberArk CCP (Central Credential Provider)
//	aws:<secret-id>[#<json-field>]           AWS Secrets Manager (SigV4, no SDK)
//	azure:<vault-name>/<secret-name>         Azure Key Vault (client-credentials)
//	gcp:<project>/<secret>[/<version>]       GCP Secret Manager (service-account JWT)
//	literal:<value>                          escape hatch (a value starting with a scheme)
//
// Anything else is a literal. Backend access settings (addresses, role IDs,
// client credentials) come from the ENVIRONMENT only — never probectl config
// files — and every backend call rides TLS with certificate verification
// (docs/guardrails.md G7-12).
//
// # Guardrails (§7: 1, 3, 6; the S41 'watch out for')
//
//   - Fail closed: an unresolvable reference is an error, never an empty or
//     partial credential.
//   - No plaintext at rest: references resolve in memory at use time; resolved
//     values are cached ONLY encrypted (AES-256-GCM via the internal/crypto
//     provider, a per-process ephemeral key) and only for the lease TTL.
//   - Short-lived leases: cache entries expire (default 5m) and re-resolve, so
//     rotated upstream secrets are picked up without restarts.
//   - Redaction: errors and health snapshots never contain secret material;
//     reference strings are shown with their fragment redacted.
//   - Memory lifetime: callers that can consume bytes use ResolveBytes and call
//     the returned cleanup; byte-capable backends implement ByteSource so the
//     resolver avoids creating an immutable secret string. Resolve remains for
//     legacy config APIs that must receive strings, and documents that boundary.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// Ref is one parsed secret reference.
type Ref struct {
	Scheme string // "env", "vault", "cyberark", "aws", "azure", "gcp"
	Path   string // backend-specific locator (no field/fragment)
	Field  string // optional sub-field (#fragment)
}

// Redacted renders the reference for logs/health: locator yes, fragment
// REDACTED (fields can leak key names like "password"; cheap to hide).
func (r Ref) Redacted() string {
	if r.Field == "" {
		return r.Scheme + ":" + r.Path
	}
	return r.Scheme + ":" + r.Path + "#…"
}

// schemes the resolver recognizes (a value with any other prefix is literal).
var schemes = map[string]bool{"env": true, "vault": true, "cyberark": true, "aws": true, "azure": true, "gcp": true}

// IsRef reports whether raw is a secret reference (vs a literal value).
func IsRef(raw string) bool {
	if strings.HasPrefix(raw, "literal:") {
		return false
	}
	i := strings.IndexByte(raw, ':')
	return i > 0 && schemes[raw[:i]]
}

// Parse splits a reference. Call IsRef first; Parse fails on non-references.
func Parse(raw string) (Ref, error) {
	if !IsRef(raw) {
		return Ref{}, fmt.Errorf("secrets: %q is not a secret reference", raw)
	}
	i := strings.IndexByte(raw, ':')
	ref := Ref{Scheme: raw[:i]}
	rest := raw[i+1:]
	if j := strings.IndexByte(rest, '#'); j >= 0 {
		ref.Path, ref.Field = rest[:j], rest[j+1:]
	} else {
		ref.Path = rest
	}
	if ref.Path == "" {
		return Ref{}, fmt.Errorf("secrets: empty path in %s reference", ref.Scheme)
	}
	return ref, nil
}

// ValidateTenantReferencePrefix checks an operator-supplied namespace before
// tenant input can be resolved with deployment secret-store credentials. The
// tenant token must occupy a complete path segment and the prefix must end at
// a path boundary; otherwise a tenant ID can match a sibling's name.
func ValidateTenantReferencePrefix(prefix string) error {
	if prefix == "" {
		return nil // an unset policy refuses all tenant references
	}
	const token = "{tenant}"
	if strings.TrimSpace(prefix) != prefix || !IsRef(prefix) || strings.HasPrefix(prefix, "env:") ||
		strings.Count(prefix, token) != 1 || !strings.Contains(prefix, "/"+token+"/") ||
		!strings.HasSuffix(prefix, "/") || strings.ContainsAny(prefix, "\\?%# \t\r\n") {
		return errors.New("tenant secret reference prefix must contain one complete {tenant} path segment and end in /")
	}
	ref, err := Parse(strings.TrimSuffix(prefix, "/"))
	if err != nil {
		return errors.New("tenant secret reference prefix is malformed")
	}
	for _, segment := range strings.Split(ref.Path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("tenant secret reference prefix has an empty or dot path segment")
		}
	}
	return nil
}

// Source fetches one secret from one backend. Implementations never log the
// returned value and return redacted errors.
type Source interface {
	Scheme() string
	Fetch(ctx context.Context, ref Ref) (string, error)
}

// ByteSource is an optional custody-tight Source extension. Backends that can
// materialize secret values as caller-owned bytes implement this so ResolveBytes
// can avoid creating an immutable Go string for the secret. Cleanup is called
// after the resolver/client boundary consumes the bytes.
type ByteSource interface {
	FetchBytes(ctx context.Context, ref Ref) ([]byte, func(), error)
}

// ErrUnavailable wraps backend-unreachable failures (still fail-closed — the
// caller gets an error, never a guess; the sentinel only aids health/ops).
var ErrUnavailable = errors.New("secrets: backend unavailable")

// DefaultLease bounds how long a resolved value may be served from cache
// before re-resolving (the short-lived-lease behavior).
const DefaultLease = 5 * time.Minute

type cacheEntry struct {
	sealed  []byte // AES-256-GCM via internal/crypto — never plaintext at rest
	expires time.Time
}

// BackendHealth is one backend's operational snapshot (no secret material).
type BackendHealth struct {
	Scheme       string    `json:"scheme"`
	Configured   bool      `json:"configured"`
	Resolves     int       `json:"resolves"`
	Failures     int       `json:"failures"`
	LastOK       time.Time `json:"last_ok,omitempty"`
	LastError    string    `json:"last_error,omitempty"` // fixed deployment error category
	LastErrorAt  time.Time `json:"last_error_at,omitempty"`
	CachedLeases int       `json:"cached_leases"`
}

// Resolver routes references to backends with sealed, lease-bound caching.
type Resolver struct {
	mu       sync.Mutex
	backends map[string]Source
	cache    map[string]cacheEntry
	stats    map[string]*BackendHealth
	lease    time.Duration
	key      []byte // ephemeral per-process cache key
	clock    func() time.Time
	closed   bool
}

// NewResolver builds a resolver over the given backends. lease <= 0 takes
// DefaultLease.
func NewResolver(lease time.Duration, backends ...Source) (*Resolver, error) {
	if lease <= 0 {
		lease = DefaultLease
	}
	key, err := crypto.Default.Random(32)
	if err != nil {
		return nil, fmt.Errorf("secrets: cache key: %w", err)
	}
	r := &Resolver{
		backends: map[string]Source{},
		cache:    map[string]cacheEntry{},
		stats:    map[string]*BackendHealth{},
		lease:    lease,
		key:      key,
		clock:    time.Now,
	}
	for _, b := range backends {
		r.backends[b.Scheme()] = b
		r.stats[b.Scheme()] = &BackendHealth{Scheme: b.Scheme(), Configured: true}
	}
	return r, nil
}

// Resolve returns the value for raw as a string: literals pass through (with
// the "literal:" escape stripped), references resolve via their backend. The
// byte buffer used internally is zeroized after the string crosses this API
// boundary. Fails closed on unknown schemes, unconfigured backends, and backend
// errors.
func (r *Resolver) Resolve(ctx context.Context, raw string) (string, error) {
	plain, cleanup, err := r.ResolveBytes(ctx, raw)
	if err != nil {
		return "", err
	}
	defer cleanup()
	return string(plain), nil
}

// ResolveBytes returns caller-owned resolved bytes plus a cleanup function that
// must be called once the backend/client boundary has consumed them.
func (r *Resolver) ResolveBytes(ctx context.Context, raw string) ([]byte, func(), error) {
	return r.resolveBytes(ctx, raw, true)
}

// ResolveBytesUncached resolves a tenant-owned reference on every use. It
// leaves deployment leases and shared health counters untouched. This lets a
// tenant revoke a BYOK key (docs/byok.md) without waiting for a lease to expire
// or disclosing tenant activity through the deployment health view.
func (r *Resolver) ResolveBytesUncached(ctx context.Context, raw string) ([]byte, func(), error) {
	return r.resolveBytes(ctx, raw, false)
}

func (r *Resolver) resolveBytes(ctx context.Context, raw string, cached bool) ([]byte, func(), error) {
	if !IsRef(raw) {
		plain := []byte(strings.TrimPrefix(raw, "literal:"))
		return plain, func() { crypto.Zeroize(plain) }, nil
	}
	ref, err := Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	now := r.clock()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("secrets: resolver is closed")
	}
	if e, ok := r.cache[raw]; cached && ok {
		if now.Before(e.expires) {
			plain, derr := crypto.Default.Decrypt(r.key, e.sealed, []byte(raw))
			r.mu.Unlock()
			if derr != nil {
				return nil, nil, fmt.Errorf("secrets: cache unseal %s: %w", ref.Redacted(), derr)
			}
			return plain, func() { crypto.Zeroize(plain) }, nil
		}
		crypto.Zeroize(e.sealed)
		delete(r.cache, raw)
	}
	src := r.backends[ref.Scheme]
	st := r.stats[ref.Scheme]
	r.mu.Unlock()

	if src == nil {
		return nil, nil, fmt.Errorf("secrets: %s backend not configured (reference %s)", ref.Scheme, ref.Redacted())
	}
	valueBytes, valueCleanup, ferr := fetchBytes(ctx, src, ref)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		cleanupBytes(valueBytes, valueCleanup)
		return nil, nil, fmt.Errorf("secrets: resolver is closed")
	}
	if ferr != nil {
		if cached {
			st.Failures++
			st.LastError = "secrets: backend resolution failed"
			if errors.Is(ferr, ErrUnavailable) {
				st.LastError = ErrUnavailable.Error()
			}
			st.LastErrorAt = now
			// A failed deployment lookup invalidates its cached lease.
			if old, ok := r.cache[raw]; ok {
				crypto.Zeroize(old.sealed)
				delete(r.cache, raw)
			}
		}
		cleanupBytes(valueBytes, valueCleanup)
		return nil, nil, fmt.Errorf("secrets: resolve %s: %w", ref.Redacted(), ferr)
	}
	if !cached {
		return valueBytes, func() { cleanupBytes(valueBytes, valueCleanup) }, nil
	}
	st.Resolves++
	st.LastOK = now
	sealed, serr := crypto.Default.Encrypt(r.key, valueBytes, []byte(raw))
	if serr == nil {
		if old, ok := r.cache[raw]; ok {
			crypto.Zeroize(old.sealed)
		}
		r.cache[raw] = cacheEntry{sealed: sealed, expires: now.Add(r.lease)}
	}
	return valueBytes, func() { cleanupBytes(valueBytes, valueCleanup) }, nil
}

func fetchBytes(ctx context.Context, src Source, ref Ref) ([]byte, func(), error) {
	if bs, ok := src.(ByteSource); ok {
		return bs.FetchBytes(ctx, ref)
	}
	value, err := src.Fetch(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	return []byte(value), nil, nil
}

func cleanupBytes(b []byte, cleanup func()) {
	crypto.Zeroize(b)
	if cleanup != nil {
		cleanup()
	}
}

// Health returns sorted deployment backend snapshots. Tenant-owned lookups
// contribute no activity, lease state or error details to this shared view.
func (r *Resolver) Health() []BackendHealth {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	live := map[string]int{}
	for raw, e := range r.cache {
		if now.Before(e.expires) {
			if ref, err := Parse(raw); err == nil {
				live[ref.Scheme]++
			}
		}
	}
	out := make([]BackendHealth, 0, len(r.stats))
	for scheme, st := range r.stats {
		h := *st
		h.CachedLeases = live[scheme]
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scheme < out[j].Scheme })
	return out
}

// Schemes lists the configured backend schemes (sorted).
func (r *Resolver) Schemes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.backends))
	for s := range r.backends {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Close wipes the resolver's ephemeral cache key and sealed cache entries.
// After Close, Resolve/ResolveBytes fail closed.
func (r *Resolver) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	crypto.Zeroize(r.key)
	r.key = nil
	for raw, e := range r.cache {
		crypto.Zeroize(e.sealed)
		delete(r.cache, raw)
	}
	r.closed = true
}
