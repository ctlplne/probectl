// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package tenantkeys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/license"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

func testMaster(t *testing.T) *crypto.Envelope {
	t.Helper()
	kek := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	kp, err := crypto.NewStaticKeyProviderFromBase64("master", kek)
	if err != nil {
		t.Fatal(err)
	}
	return crypto.NewEnvelope(kp)
}

func newRing(t *testing.T, resolve RefResolver) (*Keyring, *MemStore) {
	t.Helper()
	store := newMemStore()
	k, err := NewKeyring(store, testMaster(t), resolve)
	if err != nil {
		t.Fatal(err)
	}
	// AUTHZ-10: the zero-value policy refuses every BYOK reference (fail
	// closed). Tests that exercise BYOK use the "vault:kv/{tenant}/" namespace, so pin
	// a matching operator policy here; the dedicated AUTHZ-10 tests install
	// their own stricter policy.
	k.WithBYOKRefPolicy(NewBYOKRefPolicy("vault:kv/{tenant}/"))
	return k, store
}

func TestDeploymentKeyringWithoutResolverKeepsManagedKeysButRefusesBYOK(t *testing.T) {
	st := newMemStore()
	ring, err := NewDeploymentKeyring(st, testMaster(t), nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	sealed, err := ring.Seal(ctx, "tenant-a", []byte("managed-secret"), []byte("scope"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ring.Open(ctx, "tenant-a", sealed, []byte("scope"))
	if err != nil || string(plain) != "managed-secret" {
		t.Fatalf("managed key must remain usable: %q %v", plain, err)
	}
	if _, err := ring.RotateAudited(ctx, "tenant-a", "admin", ModeBYOK, "vault:kv/tenant-a/key", ""); !errors.Is(err, tenantcrypto.ErrBYOKRefRejected) {
		t.Fatalf("deployment with no BYOK policy/resolver accepted a reference: %v", err)
	}
	chain, err := st.Chain(ctx, "tenant-a")
	if err != nil || len(chain) != 1 || chain[0].Mode != ModeManaged {
		t.Fatalf("BYOK rejection changed the managed chain: %+v %v", chain, err)
	}
	if _, err := NewDeploymentKeyring(nil, testMaster(t), nil, "", nil); err == nil {
		t.Fatal("deployment keyring accepted no store")
	}
}

func byokMaterial(material string) ([]byte, func()) {
	b := []byte(material)
	return b, func() { crypto.Zeroize(b) }
}

type recordingProvider struct {
	base       crypto.Provider
	encryptKey []byte
	decryptKey []byte
}

func (p *recordingProvider) Hash(data []byte) []byte { return p.base.Hash(data) }

func (p *recordingProvider) Random(n int) ([]byte, error) { return p.base.Random(n) }

func (p *recordingProvider) Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	p.encryptKey = key
	return p.base.Encrypt(key, plaintext, aad)
}

func (p *recordingProvider) Decrypt(key, ciphertext, aad []byte) ([]byte, error) {
	p.decryptKey = key
	return p.base.Decrypt(key, ciphertext, aad)
}

func (p *recordingProvider) Sign(key, data []byte) []byte { return p.base.Sign(key, data) }

func (p *recordingProvider) Verify(key, data, mac []byte) bool {
	return p.base.Verify(key, data, mac)
}

// TestPerTenantIsolation is the named isolation test: tenant A's key cannot
// read tenant B's data — a blob sealed for A fails to open as B (and vice
// versa), even with identical plaintext/AAD.
func TestPerTenantIsolation(t *testing.T) {
	k, _ := newRing(t, nil)
	ctx := context.Background()
	aad := []byte("alert-channel-secret")

	sealedA, err := k.Seal(ctx, "tnA", []byte("hmac-secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	sealedB, err := k.Seal(ctx, "tnB", []byte("hmac-secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if sealedA == sealedB {
		t.Fatal("two tenants sealing the same plaintext must not produce the same blob")
	}

	// The right tenant opens its own.
	plain, err := k.Open(ctx, "tnA", sealedA, aad)
	if err != nil || string(plain) != "hmac-secret" {
		t.Fatalf("own open: %q %v", plain, err)
	}
	// The WRONG tenant cannot open it — cross-tenant replay fails.
	if _, err := k.Open(ctx, "tnB", sealedA, aad); err == nil {
		t.Fatal("tenant B must not open tenant A's blob")
	}
	if _, err := k.Open(ctx, "tnA", sealedB, aad); err == nil {
		t.Fatal("tenant A must not open tenant B's blob")
	}
}

// TestRotationNoDowntime is the named rotation test: after rotation, v1
// blobs still open (retired = decrypt-only), new seals carry v2, and both
// generations decrypt — no downtime, no re-encryption required.
func TestRotationNoDowntime(t *testing.T) {
	k, store := newRing(t, nil)
	ctx := context.Background()
	aad := []byte("x")

	v1blob, err := k.Seal(ctx, "tnA", []byte("first"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v1blob, "tk1:1:") {
		t.Fatalf("v1 format: %s", v1blob)
	}

	kv, err := k.rotate(ctx, "tnA", ModeManaged, "")
	if err != nil || kv.Version != 2 {
		t.Fatalf("rotate: %+v %v", kv, err)
	}
	v2blob, err := k.Seal(ctx, "tnA", []byte("second"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v2blob, "tk1:2:") {
		t.Fatalf("new seals must use the new version: %s", v2blob)
	}
	// Both generations open.
	if p, err := k.Open(ctx, "tnA", v1blob, aad); err != nil || string(p) != "first" {
		t.Fatalf("v1 after rotation: %q %v", p, err)
	}
	if p, err := k.Open(ctx, "tnA", v2blob, aad); err != nil || string(p) != "second" {
		t.Fatalf("v2: %q %v", p, err)
	}
	// The chain shows v1 retired, v2 active.
	chain, _ := store.Chain(ctx, "tnA")
	if len(chain) != 2 || chain[0].State != StateActive || chain[1].State != StateRetired {
		t.Fatalf("chain: %+v", chain)
	}
}

// TestKeyRotateAtomicOnInsertFailure is the rotation atomicity regression:
// building the successor, retiring the predecessor, inserting the successor,
// and recording the mandatory audit event are one commit. A failed successor
// insert must leave the previous active key usable, and must not touch another
// tenant's independent chain.
func TestKeyRotateAtomicOnInsertFailure(t *testing.T) {
	store := newMemStore()
	k, err := NewKeyring(store, testMaster(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	aad := []byte("rotation-atomicity")
	blobA, err := k.Seal(ctx, "tnA", []byte("tenant-a"), aad)
	if err != nil {
		t.Fatalf("seed tenant A: %v", err)
	}
	blobB, err := k.Seal(ctx, "tnB", []byte("tenant-b"), aad)
	if err != nil {
		t.Fatalf("seed tenant B: %v", err)
	}

	store.injectRotationInsertFailure(errors.New("injected successor insert failure"))
	if _, err := k.rotate(ctx, "tnA", ModeManaged, ""); err == nil {
		t.Fatal("rotation with an injected successor failure must fail")
	}

	activeA, err := store.ActiveVersion(ctx, "tnA")
	if err != nil {
		t.Fatalf("tenant A active version: %v", err)
	}
	if activeA == nil || activeA.Version != 1 || activeA.State != StateActive {
		t.Fatalf("failed rotation retired tenant A's only active key: %+v", activeA)
	}
	activeB, err := store.ActiveVersion(ctx, "tnB")
	if err != nil {
		t.Fatalf("tenant B active version: %v", err)
	}
	if activeB == nil || activeB.Version != 1 || activeB.State != StateActive {
		t.Fatalf("tenant A failure changed tenant B's chain: %+v", activeB)
	}
	if plain, err := k.Open(ctx, "tnA", blobA, aad); err != nil || string(plain) != "tenant-a" {
		t.Fatalf("tenant A old ciphertext after failed rotation: %q %v", plain, err)
	}
	if plain, err := k.Open(ctx, "tnB", blobB, aad); err != nil || string(plain) != "tenant-b" {
		t.Fatalf("tenant B ciphertext after tenant A failure: %q %v", plain, err)
	}
}

func TestKeyRotateAtomicOnAuditFailure(t *testing.T) {
	k, store := newRing(t, nil)
	ctx := context.Background()
	aad := []byte("rotation-audit-atomicity")
	blobA, err := k.Seal(ctx, "tnA", []byte("tenant-a"), aad)
	if err != nil {
		t.Fatalf("seed tenant A: %v", err)
	}
	blobB, err := k.Seal(ctx, "tnB", []byte("tenant-b"), aad)
	if err != nil {
		t.Fatalf("seed tenant B: %v", err)
	}

	store.injectRotationAuditFailure(errors.New("injected mandatory audit failure"))
	if _, err := NewManager(k).RotateKey(ctx, "tnA", "alice@example.test", ModeManaged, "", ""); !errors.Is(err, tenantcrypto.ErrKeyRotationUnavailable) {
		t.Fatalf("rotation whose mandatory audit append fails = %v, want unavailable", err)
	}
	chainA, err := store.Chain(ctx, "tnA")
	if err != nil {
		t.Fatalf("tenant A chain: %v", err)
	}
	if len(chainA) != 1 || chainA[0].Version != 1 || chainA[0].State != StateActive {
		t.Fatalf("audit failure published tenant A's staged rotation: %+v", chainA)
	}
	chainB, err := store.Chain(ctx, "tnB")
	if err != nil {
		t.Fatalf("tenant B chain: %v", err)
	}
	if len(chainB) != 1 || chainB[0].Version != 1 || chainB[0].State != StateActive {
		t.Fatalf("tenant A audit failure changed tenant B's chain: %+v", chainB)
	}
	if len(store.committedRotationAudits) != 0 {
		t.Fatalf("failed transaction published an audit record: %+v", store.committedRotationAudits)
	}
	if plain, err := k.Open(ctx, "tnA", blobA, aad); err != nil || string(plain) != "tenant-a" {
		t.Fatalf("tenant A old ciphertext after audit failure: %q %v", plain, err)
	}
	if plain, err := k.Open(ctx, "tnB", blobB, aad); err != nil || string(plain) != "tenant-b" {
		t.Fatalf("tenant B ciphertext after tenant A audit failure: %q %v", plain, err)
	}
}

func TestKeyRotateConcurrentSerializesVersions(t *testing.T) {
	k, store := newRing(t, nil)
	ctx := context.Background()
	if _, err := k.Seal(ctx, "tnA", []byte("seed-a"), nil); err != nil {
		t.Fatalf("seed tenant A: %v", err)
	}
	blobB, err := k.Seal(ctx, "tnB", []byte("seed-b"), nil)
	if err != nil {
		t.Fatalf("seed tenant B: %v", err)
	}

	const rotations = 8
	errs := make(chan error, rotations)
	var wg sync.WaitGroup
	for i := 0; i < rotations; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := k.RotateAudited(ctx, "tnA", "rotator@example.test", ModeManaged, "", "")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent rotation: %v", err)
		}
	}

	chainA, err := store.Chain(ctx, "tnA")
	if err != nil {
		t.Fatalf("tenant A chain: %v", err)
	}
	if len(chainA) != rotations+1 {
		t.Fatalf("tenant A chain length = %d, want %d: %+v", len(chainA), rotations+1, chainA)
	}
	seen := make(map[int]bool, len(chainA))
	active := 0
	for _, kv := range chainA {
		if seen[kv.Version] {
			t.Fatalf("duplicate serialized version %d: %+v", kv.Version, chainA)
		}
		seen[kv.Version] = true
		if kv.State == StateActive {
			active++
		}
	}
	if active != 1 || chainA[0].Version != rotations+1 || chainA[0].State != StateActive {
		t.Fatalf("serialized chain has %d active versions: %+v", active, chainA)
	}
	if len(store.committedRotationAudits) != rotations {
		t.Fatalf("committed rotation audits = %d, want %d", len(store.committedRotationAudits), rotations)
	}
	chainB, err := store.Chain(ctx, "tnB")
	if err != nil {
		t.Fatalf("tenant B chain: %v", err)
	}
	if len(chainB) != 1 || chainB[0].State != StateActive {
		t.Fatalf("tenant A rotations changed tenant B's chain: %+v", chainB)
	}
	if plain, err := k.Open(ctx, "tnB", blobB, nil); err != nil || string(plain) != "seed-b" {
		t.Fatalf("tenant B ciphertext after tenant A rotations: %q %v", plain, err)
	}
}

// TestCryptoOffboard is the named offboarding test: destroying the tenant's
// keys renders every blob permanently unreadable, sealing refuses to
// silently re-key, key material is wiped from the store, and the other
// tenant is untouched.
func TestCryptoOffboard(t *testing.T) {
	k, store := newRing(t, nil)
	ctx := context.Background()
	aad := []byte("x")

	blobA, _ := k.Seal(ctx, "tnA", []byte("doomed"), aad)
	_, _ = k.rotate(ctx, "tnA", ModeManaged, "")
	blobA2, _ := k.Seal(ctx, "tnA", []byte("doomed-v2"), aad)
	blobB, _ := k.Seal(ctx, "tnB", []byte("survivor"), aad)

	n, err := k.DestroyKeys(ctx, "tnA")
	if err != nil || n != 2 {
		t.Fatalf("destroy: n=%d err=%v", n, err)
	}
	// Every generation is unreadable, with the specific destroyed error.
	for _, blob := range []string{blobA, blobA2} {
		if _, err := k.Open(ctx, "tnA", blob, aad); !errors.Is(err, ErrKeyDestroyed) {
			t.Fatalf("post-destroy open must fail destroyed: %v", err)
		}
	}
	// Sealing after destruction refuses to re-key.
	if _, err := k.Seal(ctx, "tnA", []byte("new"), aad); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("post-destroy seal must fail destroyed: %v", err)
	}
	if _, err := k.rotate(ctx, "tnA", ModeManaged, ""); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("post-destroy rotation must fail destroyed: %v", err)
	}
	// Key material is wiped from the store.
	chain, _ := store.Chain(ctx, "tnA")
	for _, kv := range chain {
		if len(kv.WrappedKEK) != 0 || kv.BYOKRef != "" || kv.State != StateDestroyed {
			t.Fatalf("material must be wiped: %+v", kv)
		}
	}
	// The other tenant is untouched.
	if p, err := k.Open(ctx, "tnB", blobB, aad); err != nil || string(p) != "survivor" {
		t.Fatalf("tenant B after A's offboarding: %q %v", p, err)
	}
}

// TestBYOKFailSafe: byok material resolves through the customer's reference;
// an unresolvable reference fails seal AND open with NO shared-key fallback;
// a dead reference is rejected BEFORE activation (the lockout guard).
func TestBYOKFailSafe(t *testing.T) {
	material := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	live := true
	resolve := func(_ context.Context, ref string) ([]byte, func(), error) {
		if !live {
			return nil, nil, errors.New("vault sealed")
		}
		if ref != "vault:kv/tnA/tenants/acme#kek" {
			return nil, nil, errors.New("not found")
		}
		b, cleanup := byokMaterial(material)
		return b, cleanup, nil
	}
	k, _ := newRing(t, resolve)
	ctx := context.Background()
	aad := []byte("x")

	// A dead reference cannot become the active key.
	if _, err := k.rotate(ctx, "tnA", ModeBYOK, "vault:kv/wrong#ref"); err == nil {
		t.Fatal("a dead byok reference must be rejected before activation")
	}
	// A live one rotates in.
	kv, err := k.rotate(ctx, "tnA", ModeBYOK, "vault:kv/tnA/tenants/acme#kek")
	if err != nil || kv.Mode != ModeBYOK {
		t.Fatalf("byok rotate: %+v %v", kv, err)
	}
	blob, err := k.Seal(ctx, "tnA", []byte("customer-keyed"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := k.Open(ctx, "tnA", blob, aad); err != nil || string(p) != "customer-keyed" {
		t.Fatalf("byok round-trip: %q %v", p, err)
	}

	// The customer revokes access: seal AND open fail safe — never a
	// fallback to the deployment master or any shared key.
	live = false
	k.purgeTenant("tnA")
	if _, err := k.Open(ctx, "tnA", blob, aad); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("revoked byok open must fail unavailable: %v", err)
	}
	if _, err := k.Seal(ctx, "tnA", []byte("more"), aad); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("revoked byok seal must fail unavailable: %v", err)
	}
}

// TestBYOKRevocationInstantTTLZero: KEYS-002. With the default BYOK TTL of 0
// (resolve-on-every-use), revoking the customer's reference makes Open fail
// within the SAME process WITHOUT any explicit cache purge — there is no 30s
// window during which a revoked BYOK key still decrypts.
func TestBYOKRevocationInstantTTLZero(t *testing.T) {
	material := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	live := true
	resolve := func(_ context.Context, _ string) ([]byte, func(), error) {
		if !live {
			return nil, nil, errors.New("revoked")
		}
		b, cleanup := byokMaterial(material)
		return b, cleanup, nil
	}
	k, _ := newRing(t, resolve)
	// Pin the clock so the test cannot accidentally rely on wall-clock TTL expiry.
	now := time.Unix(1_000, 0)
	k.withClock(func() time.Time { return now })
	// Default byokTTL is 0; assert it (the property under test).
	if k.byokTTL != 0 {
		t.Fatalf("default byokTTL = %v, want 0 (resolve-on-every-use)", k.byokTTL)
	}
	ctx := context.Background()
	aad := []byte("x")

	kv, err := k.rotate(ctx, "tnA", ModeBYOK, "vault:kv/tnA/acme#kek")
	if err != nil || kv.Mode != ModeBYOK {
		t.Fatalf("byok rotate: %+v %v", kv, err)
	}
	blob, err := k.Seal(ctx, "tnA", []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := k.Open(ctx, "tnA", blob, aad); err != nil || string(p) != "secret" {
		t.Fatalf("pre-revocation open: %q %v", p, err)
	}

	// Revoke. NO purgeTenant, NO clock advance — TTL 0 means the next Open
	// re-resolves and finds the reference gone.
	live = false
	if _, err := k.Open(ctx, "tnA", blob, aad); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("revoked byok open must fail unavailable immediately (TTL 0): %v", err)
	}
}

func TestBYOKPositiveTTLZeroizesExpiredCache(t *testing.T) {
	material := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	var resolves int
	resolve := func(_ context.Context, _ string) ([]byte, func(), error) {
		resolves++
		b, cleanup := byokMaterial(material)
		return b, cleanup, nil
	}
	k, _ := newRing(t, resolve)
	now := time.Unix(30_000, 0)
	k.withClock(func() time.Time { return now }).withBYOKTTL(time.Second)
	ctx := context.Background()
	aad := []byte("x")

	kv, err := k.rotate(ctx, "tnA", ModeBYOK, "vault:kv/tnA/acme#kek")
	if err != nil || kv.Mode != ModeBYOK {
		t.Fatalf("byok rotate: %+v %v", kv, err)
	}
	blob, err := k.Seal(ctx, "tnA", []byte("secret"), aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	cached := captureCachedKEK(t, k, "tnA", kv.Version)
	if cached == nil || allZero(cached) {
		t.Fatalf("expected non-zero cached BYOK KEK before expiry: %x", cached)
	}
	resolvesBeforeCacheHit := resolves
	plain, err := k.Open(ctx, "tnA", blob, aad)
	if err != nil || string(plain) != "secret" {
		t.Fatalf("open through live BYOK cache: %q %v", plain, err)
	}
	crypto.Zeroize(plain)
	if resolves != resolvesBeforeCacheHit {
		t.Fatalf("live BYOK cache hit re-resolved: before=%d after=%d", resolvesBeforeCacheHit, resolves)
	}

	now = now.Add(2 * time.Second)
	plain, err = k.Open(ctx, "tnA", blob, aad)
	if err != nil || string(plain) != "secret" {
		t.Fatalf("open after BYOK cache expiry: %q %v", plain, err)
	}
	crypto.Zeroize(plain)
	if !allZero(cached) {
		t.Fatalf("expired BYOK cached KEK was not zeroized: %x", cached)
	}
	if resolves != resolvesBeforeCacheHit+1 {
		t.Fatalf("expected BYOK cache expiry to re-resolve once, before=%d after=%d", resolvesBeforeCacheHit, resolves)
	}
}

func TestBYOKResolverSlicesZeroizedAfterSealOpen(t *testing.T) {
	material := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	var resolved [][]byte
	resolve := func(_ context.Context, _ string) ([]byte, func(), error) {
		b, cleanup := byokMaterial(material)
		resolved = append(resolved, b)
		return b, cleanup, nil
	}
	k, _ := newRing(t, resolve)
	ctx := context.Background()
	aad := []byte("x")

	base := crypto.Default
	rec := &recordingProvider{base: base}
	crypto.Default = rec
	t.Cleanup(func() { crypto.Default = base })

	if _, err := k.rotate(ctx, "tnA", ModeBYOK, "vault:kv/tnA/acme#kek"); err != nil {
		t.Fatalf("byok rotate: %v", err)
	}
	blob, err := k.Seal(ctx, "tnA", []byte("secret"), aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if rec.encryptKey == nil || !allZero(rec.encryptKey) {
		t.Fatalf("uncached BYOK seal KEK was not zeroized: %x", rec.encryptKey)
	}
	for i, b := range resolved {
		if !allZero(b) {
			t.Fatalf("resolved base64 material %d was not zeroized after seal path: %x", i, b)
		}
	}

	plain, err := k.Open(ctx, "tnA", blob, aad)
	if err != nil || string(plain) != "secret" {
		t.Fatalf("open: %q %v", plain, err)
	}
	crypto.Zeroize(plain)
	if rec.decryptKey == nil || !allZero(rec.decryptKey) {
		t.Fatalf("uncached BYOK open KEK was not zeroized: %x", rec.decryptKey)
	}
	for i, b := range resolved {
		if !allZero(b) {
			t.Fatalf("resolved base64 material %d was not zeroized after open path: %x", i, b)
		}
	}
}

// TestManagedKEKCacheTTLZeroizesExpiredEntry is the KEYS-003 regression guard:
// an expired managed KEK cache hit must wipe the old cached bytes before the
// keyring unwraps and caches a fresh copy.
func TestManagedKEKCacheTTLZeroizesExpiredEntry(t *testing.T) {
	k, _ := newRing(t, nil)
	now := time.Unix(10_000, 0)
	k.withClock(func() time.Time { return now }).withTTL(time.Second)
	ctx := context.Background()
	aad := []byte("x")

	blob, err := k.Seal(ctx, "tnA", []byte("secret"), aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	expired := captureCachedKEK(t, k, "tnA", 1)
	if expired == nil || allZero(expired) {
		t.Fatalf("expected non-zero cached KEK before expiry: %x", expired)
	}

	now = now.Add(2 * time.Second)
	plain, err := k.Open(ctx, "tnA", blob, aad)
	if err != nil || string(plain) != "secret" {
		t.Fatalf("open through refreshed cache: %q %v", plain, err)
	}
	if !allZero(expired) {
		t.Fatalf("expired cached KEK was not zeroized: %x", expired)
	}
	refreshed := captureCachedKEK(t, k, "tnA", 1)
	if refreshed == nil || allZero(refreshed) {
		t.Fatalf("expected refreshed non-zero cached KEK after open: %x", refreshed)
	}
}

// TestManagedKEKCacheOverwriteZeroizesPreviousEntry is the KEYS-003 overwrite
// guard: replacing a cache entry must wipe the old entry's raw bytes first.
func TestManagedKEKCacheOverwriteZeroizesPreviousEntry(t *testing.T) {
	k, _ := newRing(t, nil)
	k.withTTL(time.Minute)

	first := bytes.Repeat([]byte{0x11}, 32)
	second := bytes.Repeat([]byte{0x22}, 32)
	k.cachePut("tnA", 1, ModeManaged, first)
	oldCached := captureCachedKEK(t, k, "tnA", 1)
	if oldCached == nil || allZero(oldCached) {
		t.Fatalf("expected non-zero first cached KEK: %x", oldCached)
	}

	k.cachePut("tnA", 1, ModeManaged, second)
	if !allZero(oldCached) {
		t.Fatalf("overwritten cached KEK was not zeroized: %x", oldCached)
	}
	current := captureCachedKEK(t, k, "tnA", 1)
	if !bytes.Equal(current, second) {
		t.Fatalf("current cached KEK = %x, want %x", current, second)
	}
}

func TestManagedCacheEvictionPreservesRotationReads(t *testing.T) {
	k, _ := newRing(t, nil)
	now := time.Unix(20_000, 0)
	k.withClock(func() time.Time { return now }).withTTL(time.Second)
	ctx := context.Background()
	aad := []byte("x")

	v1, err := k.Seal(ctx, "tnA", []byte("first"), aad)
	if err != nil {
		t.Fatalf("seal v1: %v", err)
	}
	cachedV1 := captureCachedKEK(t, k, "tnA", 1)
	if cachedV1 == nil || allZero(cachedV1) {
		t.Fatalf("expected cached v1 KEK before rotation: %x", cachedV1)
	}
	if _, err := k.rotate(ctx, "tnA", ModeManaged, ""); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if !allZero(cachedV1) {
		t.Fatalf("rotation did not zeroize evicted v1 cache entry: %x", cachedV1)
	}
	v2, err := k.Seal(ctx, "tnA", []byte("second"), aad)
	if err != nil {
		t.Fatalf("seal v2: %v", err)
	}
	cachedV2 := captureCachedKEK(t, k, "tnA", 2)
	if cachedV2 == nil || allZero(cachedV2) {
		t.Fatalf("expected cached v2 KEK before TTL eviction: %x", cachedV2)
	}

	now = now.Add(2 * time.Second)
	if p, err := k.Open(ctx, "tnA", v1, aad); err != nil || string(p) != "first" {
		t.Fatalf("v1 after rotation/cache eviction: %q %v", p, err)
	} else {
		crypto.Zeroize(p)
	}
	if p, err := k.Open(ctx, "tnA", v2, aad); err != nil || string(p) != "second" {
		t.Fatalf("v2 after rotation/cache eviction: %q %v", p, err)
	} else {
		crypto.Zeroize(p)
	}
	if !allZero(cachedV2) {
		t.Fatalf("TTL eviction did not zeroize old v2 cache entry: %x", cachedV2)
	}
}

// TestSeamIntegration: the keyring rides the core tenantcrypto seam — new
// seals are tenant-keyed, legacy deployment-sealed and plaintext values keep
// opening, and the seam's DestroyKeys reaches the keyring.
func TestSeamIntegration(t *testing.T) {
	defer tenantcrypto.Reset()
	tenantcrypto.Reset()

	// The pre-S-T6 deployment sealer minted a legacy value.
	dep, err := tenantcrypto.NewEnvelopeSealer("deployment", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.SetPrimary(dep)
	ctx := context.Background()
	aad := []byte("alert-channel-secret")
	legacy, err := tenantcrypto.Seal(ctx, "tnA", []byte("old-secret"), aad)
	if err != nil {
		t.Fatal(err)
	}

	// S-T6 installs the keyring as primary; the deployment sealer stays an
	// opener (decrypt-on-read compatibility).
	k, _ := newRing(t, nil)
	tenantcrypto.SetPrimary(k)
	tenantcrypto.AddOpener(dep)

	fresh, err := tenantcrypto.Seal(ctx, "tnA", []byte("new-secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fresh, "tk1:") {
		t.Fatalf("new seals must be tenant-keyed: %s", fresh)
	}
	for stored, want := range map[string]string{
		fresh:        "new-secret",
		legacy:       "old-secret",
		"plain-text": "plain-text", // pre-envelope rows
	} {
		p, err := tenantcrypto.Open(ctx, "tnA", stored, aad)
		if err != nil || string(p) != want {
			t.Fatalf("open %q: %q %v", stored, p, err)
		}
	}

	// The seam reaches the keyring for crypto-offboarding.
	if n, supported, err := tenantcrypto.DestroyKeys(ctx, "tnA"); err != nil || !supported || n != 1 {
		t.Fatalf("seam destroy: n=%d supported=%v err=%v", n, supported, err)
	}
	if _, err := tenantcrypto.Open(ctx, "tnA", fresh, aad); err == nil {
		t.Fatal("post-destroy open through the seam must fail")
	}
	// Legacy deployment-sealed values are NOT tenant-keyed — they still open
	// (their store line in the erase attestation is the deletion path).
	if _, err := tenantcrypto.Open(ctx, "tnA", legacy, aad); err != nil {
		t.Fatalf("legacy value after key destroy: %v", err)
	}
}

// TestFailSafeOnStoreOutage: a key-store outage is an ERROR on seal and
// open — never a silent fallback.
func TestFailSafeOnStoreOutage(t *testing.T) {
	k, store := newRing(t, nil)
	ctx := context.Background()
	blob, _ := k.Seal(ctx, "tnA", []byte("x"), nil)
	store.failAll(true)
	k.purgeTenant("tnA")
	if _, err := k.Seal(ctx, "tnA", []byte("y"), nil); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("seal during outage: %v", err)
	}
	if _, err := k.Open(ctx, "tnA", blob, nil); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("open during outage: %v", err)
	}
}

// TestManagerAdapter: the core KeyManager contract over the keyring — chain
// state crosses as DTOs (never material), rotation maps modes/refs through.
func TestManagerAdapter(t *testing.T) {
	k, store := newRing(t, nil)
	m := NewManager(k)
	ctx := context.Background()

	if _, err := k.Seal(ctx, "tnA", []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	info, err := m.RotateKey(ctx, "tnA", "alice@example.test", ModeManaged, "", "")
	if err != nil || info.Version != 2 || info.Mode != ModeManaged || info.State != StateActive {
		t.Fatalf("rotate via manager: %+v %v", info, err)
	}
	if len(store.committedRotationAudits) != 1 ||
		store.committedRotationAudits[0].Actor != "alice@example.test" ||
		store.committedRotationAudits[0].TenantID != "tnA" {
		t.Fatalf("manager did not bind authenticated actor and tenant into atomic audit: %+v",
			store.committedRotationAudits)
	}
	chain, err := m.KeyStatus(ctx, "tnA")
	if err != nil || len(chain) != 2 {
		t.Fatalf("status: %+v %v", chain, err)
	}
	if chain[0].Version != 2 || chain[0].State != StateActive {
		t.Fatalf("newest first: %+v", chain[0])
	}
	if chain[1].State != StateRetired || chain[1].RetiredAt == "" {
		t.Fatalf("retired with timestamp: %+v", chain[1])
	}
	if chain[0].CreatedAt == "" {
		t.Fatal("created_at must serialize")
	}
	// Invalid mode is rejected before touching the chain.
	if _, err := m.RotateKey(ctx, "tnA", "alice@example.test", "weird", "", ""); err == nil {
		t.Fatal("invalid mode must be rejected")
	}
	// byok without a ref is rejected.
	if _, err := m.RotateKey(ctx, "tnA", "alice@example.test", ModeBYOK, "", ""); err == nil {
		t.Fatal("byok without ref must be rejected")
	}
}

func TestLicenseReadOnlyKeyMutationRESTPreservesDecryptClockAdvanced(t *testing.T) {
	const (
		tenantA = "00000000-0000-0000-0000-000000000011"
		tenantB = "00000000-0000-0000-0000-000000000012"
	)
	readOnlyAt := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	now := readOnlyAt.Add(-time.Second)
	ring, store := newRing(t, nil)
	ctx := context.Background()
	aad := []byte("existing-sensitive-value")
	blobs := map[string]string{}
	for _, tenantID := range []string{tenantA, tenantB} {
		blob, err := ring.Seal(ctx, tenantID, []byte("secret-"+tenantID), aad)
		if err != nil {
			t.Fatalf("seed %s: %v", tenantID, err)
		}
		blobs[tenantID] = blob
	}

	manager := tenantcrypto.GateKeyManagerWrites(
		NewManager(ring),
		license.WriteCapability(func() bool { return now.Before(readOnlyAt) }),
	)
	cfg := &config.Config{
		HTTPAddr:    ":0",
		HSTSEnabled: true,
		HSTSMaxAge:  time.Hour,
		AuthMode:    "session",
	}
	srv := control.New(cfg, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).
		WithKeyManager(manager)
	request := func(tenantID, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		principal := &auth.Principal{
			TenantID: tenantID,
			UserID:   "admin-" + tenantID,
			Email:    tenantID + "@example.test",
			Permissions: map[string]bool{
				"security.keys": true,
			},
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), principal))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	for _, tenantID := range []string{tenantA, tenantB} {
		rec := request(tenantID, http.MethodPost, "/v1/security/keys/rotate", `{"mode":"managed"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("active rotate for %s: status=%d body=%s", tenantID, rec.Code, rec.Body.String())
		}
	}
	auditCount := len(store.committedRotationAudits)

	now = readOnlyAt
	for _, tenantID := range []string{tenantA, tenantB} {
		if rec := request(tenantID, http.MethodGet, "/v1/security/keys", ""); rec.Code != http.StatusOK {
			t.Fatalf("read-only key status for %s: status=%d body=%s", tenantID, rec.Code, rec.Body.String())
		}
		for _, body := range []string{
			`{"mode":"managed"}`,
			`{"mode":"byok","byok_ref":"vault:kv/` + tenantID + `/key#key"}`,
		} {
			rec := request(tenantID, http.MethodPost, "/v1/security/keys/rotate", body)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "license_read_only") {
				t.Fatalf("read-only rotate for %s with %s: status=%d body=%s", tenantID, body, rec.Code, rec.Body.String())
			}
		}
		plain, err := ring.Open(ctx, tenantID, blobs[tenantID], aad)
		if err != nil || string(plain) != "secret-"+tenantID {
			t.Fatalf("read-only decrypt for %s = %q, %v", tenantID, plain, err)
		}
		continued, err := ring.Seal(ctx, tenantID, []byte("continued-"+tenantID), aad)
		if err != nil {
			t.Fatalf("read-only continuity seal for %s: %v", tenantID, err)
		}
		if plain, err := ring.Open(ctx, tenantID, continued, aad); err != nil || string(plain) != "continued-"+tenantID {
			t.Fatalf("read-only continuity open for %s = %q, %v", tenantID, plain, err)
		}
	}
	if got := len(store.committedRotationAudits); got != auditCount {
		t.Fatalf("read-only rotations reached key delegate: audits before=%d after=%d", auditCount, got)
	}
}

// TestStatusNeverLeaksMaterial: the Status path strips wrapped KEKs and
// refs stay (operators need the pointer) but raw key bytes never surface.
func TestStatusNeverLeaksMaterial(t *testing.T) {
	k, store := newRing(t, nil)
	ctx := context.Background()
	if _, err := k.Seal(ctx, "tnA", []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	chain, err := k.Status(ctx, "tnA")
	if err != nil || len(chain) != 1 {
		t.Fatalf("status: %v %v", chain, err)
	}
	if len(chain[0].WrappedKEK) != 0 {
		t.Fatal("Status must not carry key material")
	}
	// The store itself still holds the wrapped KEK (Status strips, not wipes).
	raw, _ := store.Chain(ctx, "tnA")
	if len(raw[0].WrappedKEK) == 0 {
		t.Fatal("the store must retain the wrapped KEK")
	}
}

// --- AUTHZ-10: tenant BYOK reference policy -------------------------------

// authz10Prefix is the operator-configured per-tenant allowed namespace used by
// the AUTHZ-10 tests: each tenant may only name references under its OWN prefix.
const authz10Prefix = "vault:secret/probectl/byok/{tenant}/"

func TestBYOKRefPolicyRejectsAmbiguousTenantPrefix(t *testing.T) {
	policy := NewBYOKRefPolicy("vault:secret/probectl/byok/{tenant}")
	if reason := policy.reject("tnA", "vault:secret/probectl/byok/tnA-other/kek"); reason == "" {
		t.Fatal("missing delimiter admitted a sibling tenant's secret reference")
	}
	if _, err := NewDeploymentKeyring(newMemStore(), testMaster(t), nil, "vault:secret/probectl/byok/{tenant}", nil); err == nil {
		t.Fatal("deployment accepted an ambiguous tenant secret namespace")
	}
}

// authz10Ring builds a keyring whose resolver returns valid 32-byte material
// ONLY for the one in-namespace reference. The policy must fence every other
// (untrusted) reference BEFORE resolution, so reaching the resolver for any
// other value is itself a failure — that is how the confused-deputy path is
// proven cut, and how literal/bare material is proven never resolved or stored.
func authz10Ring(t *testing.T, allowedRef string) (*Keyring, *MemStore) {
	t.Helper()
	material := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	resolve := func(_ context.Context, ref string) ([]byte, func(), error) {
		if ref == allowedRef {
			b := []byte(material)
			return b, func() { crypto.Zeroize(b) }, nil
		}
		t.Errorf("AUTHZ-10: resolver reached for a ref the policy must refuse: %q", ref)
		return nil, nil, errors.New("tenantkeys_test: resolver must not be reached")
	}
	store := newMemStore()
	k, err := NewKeyring(store, testMaster(t), resolve)
	if err != nil {
		t.Fatal(err)
	}
	k.WithBYOKRefPolicy(NewBYOKRefPolicy(authz10Prefix))
	return k, store
}

// TestBYOKRefPolicyRejectsUntrustedRefs (AUTHZ-10) proves the keyring refuses
// every tenant-supplied reference outside the operator policy with ONE generic
// error, accepts an in-namespace reference, and NEVER persists literal material.
func TestBYOKRefPolicyRejectsUntrustedRefs(t *testing.T) {
	const tenantA = "tnA"
	allowed := "vault:secret/probectl/byok/" + tenantA + "/kek"
	k, store := authz10Ring(t, allowed)
	m := NewManager(k)
	ctx := context.Background()

	bare := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	bad := []struct{ name, ref string }{
		{"env-set", "env:PROBECTL_SESSION_HMAC_KEY"},
		{"env-missing", "env:NOPE"},
		{"literal-escape", "literal:" + bare},
		{"bare-base64-material", bare},
		{"out-of-namespace-vault", "vault:secret/probectl/byok/tnOTHER/kek"},
		{"sibling-prefix-collision", "vault:secret/probectl/byok/tnA-other/kek"},
		{"encoded-path-separator", "vault:secret/probectl/byok/tnA/%2e%2e/tnOTHER/kek"},
		// A dot segment walks out of the namespace wherever the path is cleaned
		// before the lookup (Vault's 301 to the clean path, a normalizing front).
		{"dot-dot-into-another-tenant", "vault:secret/probectl/byok/" + tenantA + "/../tnOTHER/kek"},
		{"dot-segment", "vault:secret/probectl/byok/" + tenantA + "/./kek"},
		{"empty-segment", "vault:secret/probectl/byok/" + tenantA + "//kek"},
	}

	var messages []string
	for _, c := range bad {
		_, err := m.RotateKey(ctx, tenantA, "admin@example.test", ModeBYOK, c.ref, "")
		if err == nil {
			t.Fatalf("%s: ref %q was accepted; must be rejected", c.name, c.ref)
		}
		if !errors.Is(err, tenantcrypto.ErrBYOKRefRejected) {
			t.Fatalf("%s: error is not the generic BYOK rejection: %v", c.name, err)
		}
		messages = append(messages, err.Error())
	}
	// Existence-oracle check: every rejection yields an IDENTICAL message, so a
	// forbidden/dead/out-of-namespace ref cannot be told apart at the boundary.
	for i := 1; i < len(messages); i++ {
		if messages[i] != messages[0] {
			t.Fatalf("rejection messages diverge (existence oracle):\n  %q (%s)\n  %q (%s)",
				messages[0], bad[0].name, messages[i], bad[i].name)
		}
	}

	// Plaintext-storage closed: none of the rejected refs (literal or bare
	// base64 key material) were persisted — the chain stays empty.
	if chain, err := store.Chain(ctx, tenantA); err != nil || len(chain) != 0 {
		t.Fatalf("rejected refs must not persist any key version: chain=%+v err=%v", chain, err)
	}

	// An in-namespace reference is accepted and stored as a POINTER, not material.
	info, err := m.RotateKey(ctx, tenantA, "admin@example.test", ModeBYOK, allowed, "")
	if err != nil || info.Mode != ModeBYOK || info.State != StateActive {
		t.Fatalf("in-namespace byok ref must rotate in: %+v %v", info, err)
	}
	chain, err := store.Chain(ctx, tenantA)
	if err != nil || len(chain) != 1 {
		t.Fatalf("accepted byok ref must persist exactly one version: %+v %v", chain, err)
	}
	if chain[0].BYOKRef != allowed {
		t.Fatalf("stored byok_ref = %q, want the reference pointer %q", chain[0].BYOKRef, allowed)
	}
	if strings.Contains(chain[0].BYOKRef, bare) {
		t.Fatal("tenant_keys.byok_ref must never contain key material")
	}
}

// TestBYOKRefPolicyRESTGenericError (AUTHZ-10) drives the real handler through
// the control server and asserts every rejection is a 422 with a single fixed
// client message (request_id aside), bare key material is refused (never
// stored), and an in-namespace reference is accepted.
func TestBYOKRefPolicyRESTGenericError(t *testing.T) {
	const tenantID = "00000000-0000-0000-0000-000000000011"
	allowed := "vault:secret/probectl/byok/" + tenantID + "/kek"
	ring, store := authz10Ring(t, allowed)
	manager := tenantcrypto.GateKeyManagerWrites(
		NewManager(ring),
		license.WriteCapability(func() bool { return true }),
	)
	cfg := &config.Config{HTTPAddr: ":0", HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "session"}
	srv := control.New(cfg, logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).
		WithKeyManager(manager)

	post := func(body string) (int, string) {
		principal := &auth.Principal{
			TenantID: tenantID, UserID: "admin", Email: "admin@example.test",
			Permissions: map[string]bool{"security.keys": true},
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/security/keys/rotate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), principal))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var env struct {
			Error struct {
				Code, Message string
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
		return rec.Code, env.Error.Code + "|" + env.Error.Message
	}

	bare := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if code, msg := post(`{"mode":"byok"}`); code != http.StatusUnprocessableEntity ||
		!strings.Contains(msg, "tenant-scoped secret reference") ||
		strings.Contains(msg, "S41") || strings.Contains(msg, "vault:kv/path#key") {
		t.Fatalf("missing BYOK reference guidance: status=%d message=%q", code, msg)
	}
	bad := []string{
		`{"mode":"byok","byok_ref":"env:PROBECTL_SESSION_HMAC_KEY"}`,
		`{"mode":"byok","byok_ref":"env:NOPE"}`,
		`{"mode":"byok","byok_ref":"literal:` + bare + `"}`,
		`{"mode":"byok","byok_ref":"` + bare + `"}`,
		`{"mode":"byok","byok_ref":"vault:secret/probectl/byok/tnOTHER/kek"}`,
	}
	var want string
	for i, body := range bad {
		code, msg := post(body)
		if code != http.StatusUnprocessableEntity {
			t.Fatalf("rejection %d: status=%d body-msg=%q, want 422", i, code, msg)
		}
		if i == 0 {
			want = msg
			continue
		}
		if msg != want {
			t.Fatalf("rejection %d returned a DIFFERENT client message (existence oracle):\n  %q\n  %q", i, want, msg)
		}
	}

	// Bare base64 key material must never have been stored as a byok version.
	if chain, err := store.Chain(context.Background(), tenantID); err != nil || len(chain) != 0 {
		t.Fatalf("a rejected literal must not persist: chain=%+v err=%v", chain, err)
	}

	// An in-namespace reference is accepted (200).
	code, msg := post(`{"mode":"byok","byok_ref":"` + allowed + `"}`)
	if code != http.StatusOK {
		t.Fatalf("in-namespace byok ref: status=%d msg=%q, want 200", code, msg)
	}
}
