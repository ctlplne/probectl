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
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/control"
	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/logging"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

// fakeTransit is a Vault-compatible transit API over TLS. Its key never leaves
// it; revoked answers 403 as a disabled key or revoked token would.
type fakeTransit struct {
	mu       sync.Mutex
	key      []byte
	token    string
	revoked  bool
	encrypts int
	decrypts int
	server   *httptest.Server
	caFile   string
}

func newFakeTransit(t *testing.T, token string) *fakeTransit {
	t.Helper()
	f := &fakeTransit{key: bytes.Repeat([]byte{5}, 32), token: token}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	f.caFile = filepath.Join(t.TempDir(), "kms-ca.pem")
	if err := os.WriteFile(f.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE",
		Bytes: f.server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fakeTransit) keyURL(name string) string { return f.server.URL + "/v1/transit/keys/" + name }

func (f *fakeTransit) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != f.token || f.revoked {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var in map[string]string
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/v1/transit/encrypt/"):
		f.encrypts++
		plain, err := base64.StdEncoding.DecodeString(in["plaintext"])
		ct, eerr := crypto.Encrypt(f.key, plain, []byte(r.URL.Path))
		if err != nil || eerr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{
			"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(ct)}})
	case strings.HasPrefix(r.URL.Path, "/v1/transit/decrypt/"):
		f.decrypts++
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(in["ciphertext"], "vault:v1:"))
		plain, derr := crypto.Decrypt(f.key, raw, []byte(strings.Replace(r.URL.Path, "/decrypt/", "/encrypt/", 1)))
		if err != nil || derr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{
			"plaintext": base64.StdEncoding.EncodeToString(plain)}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeTransit) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.encrypts, f.decrypts
}

func (f *fakeTransit) setRevoked(revoked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = revoked
}

// hyokRing resolves every in-namespace token reference to token.
func hyokRing(t *testing.T, kms *fakeTransit, approved, token string) *Keyring {
	t.Helper()
	k, _ := newRing(t, func(_ context.Context, ref string) ([]byte, func(), error) {
		if !strings.HasPrefix(ref, "vault:kv/") {
			return nil, nil, errors.New("unknown reference")
		}
		value := []byte(token)
		return value, func() { crypto.Zeroize(value) }, nil
	})
	if err := k.EnableHYOK([]netip.Prefix{netip.MustParsePrefix(approved)}, kms.caFile, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	return k
}

// FX-48 (F34): a hyok tenant's values open only while its own KMS agrees.
// Every seal and every open asks the KMS (nothing unwrapped is kept), so a
// revoked key stops reads at once and a restored one serves them again; a
// value sealed under the managed key before the switch still opens.
func TestHYOKSealsUnderACustomerKeyItNeverHolds(t *testing.T) {
	kms := newFakeTransit(t, "tenant-a-token")
	k := hyokRing(t, kms, "127.0.0.0/8", "tenant-a-token")
	m := NewManager(k)
	ctx := context.Background()
	earlier, err := k.Seal(ctx, "tnA", []byte("sealed before hyok"), []byte("row-0"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := m.RotateKey(ctx, "tnA", "admin@example.test", ModeHYOK, "vault:kv/tnA/kms-token", kms.keyURL("tenant-a"))
	if err != nil || info.Mode != ModeHYOK || info.KMSKeyURL != kms.keyURL("tenant-a") {
		t.Fatalf("hyok rotation: %+v %v", info, err)
	}
	if enc, dec := kms.counts(); enc != 1 || dec != 1 {
		t.Fatalf("rotation did not prove the key with one round trip: %d encrypts, %d decrypts", enc, dec)
	}
	sealed, err := k.Seal(ctx, "tnA", []byte("db-password"), []byte("row-1"))
	if err != nil || !strings.HasPrefix(sealed, "tk1:2:") || strings.Contains(sealed, "db-password") {
		t.Fatalf("hyok seal: %q %v", sealed, err)
	}
	for range 2 {
		plain, err := k.Open(ctx, "tnA", sealed, []byte("row-1"))
		if err != nil || string(plain) != "db-password" {
			t.Fatalf("hyok open: %q %v", plain, err)
		}
	}
	if enc, dec := kms.counts(); enc != 2 || dec != 3 {
		t.Fatalf("an open was served without the KMS: %d encrypts, %d decrypts", enc, dec)
	}
	if plain, err := k.Open(ctx, "tnA", earlier, []byte("row-0")); err != nil || string(plain) != "sealed before hyok" {
		t.Fatalf("a value sealed under the earlier managed key: %q %v", plain, err)
	}
	if _, err := k.Open(ctx, "tnA", sealed, []byte("row-2")); err == nil {
		t.Fatal("a value opened under another row's binding")
	}
	if _, err := k.Open(ctx, "tnB", sealed, []byte("row-1")); err == nil {
		t.Fatal("another tenant opened a hyok value")
	}

	kms.setRevoked(true)
	if _, err := k.Open(ctx, "tnA", sealed, []byte("row-1")); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("a revoked customer key still opened a value: %v", err)
	}
	if _, err := k.Seal(ctx, "tnA", []byte("new"), nil); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("a revoked customer key still sealed a value: %v", err)
	}
	kms.setRevoked(false)
	if plain, err := k.Open(ctx, "tnA", sealed, []byte("row-1")); err != nil || string(plain) != "db-password" {
		t.Fatalf("a restored customer key did not serve the value again: %q %v", plain, err)
	}
	if n, err := k.DestroyKeys(ctx, "tnA"); err != nil || n != 2 {
		t.Fatalf("destroy: %d %v", n, err)
	}
	if _, err := k.Open(ctx, "tnA", sealed, []byte("row-1")); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("a destroyed hyok chain still opened: %v", err)
	}
}

// A hyok rotation only commits for a key that is reachable, in policy and
// round-trips; every other case returns one generic rejection and leaves
// the tenant on its previous key.
func TestHYOKRotationRefusesAKeyThatCannotServe(t *testing.T) {
	kms := newFakeTransit(t, "tenant-a-token")
	ctx := context.Background()
	inPolicy := "vault:kv/tnA/kms-token"
	for _, tc := range []struct {
		name, approved, ref, url string
		token                    string
		want                     error
	}{
		{"outside the approved CIDRs", "192.0.2.0/24", inPolicy, kms.keyURL("tenant-a"), "tenant-a-token", tenantcrypto.ErrHYOKKeyRejected},
		{"not a transit key url", "127.0.0.0/8", inPolicy, kms.server.URL + "/v1/secret/data/x", "tenant-a-token", tenantcrypto.ErrHYOKKeyRejected},
		{"plain http", "127.0.0.0/8", inPolicy, strings.Replace(kms.keyURL("tenant-a"), "https:", "http:", 1), "tenant-a-token", tenantcrypto.ErrHYOKKeyRejected},
		{"a token the KMS refuses", "127.0.0.0/8", inPolicy, kms.keyURL("tenant-a"), "wrong", tenantcrypto.ErrHYOKKeyRejected},
		{"a token reference outside the tenant namespace", "127.0.0.0/8", "vault:kv/tnB/kms-token", kms.keyURL("tenant-a"), "tenant-a-token", tenantcrypto.ErrBYOKRefRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := hyokRing(t, kms, tc.approved, tc.token)
			before, err := k.Seal(ctx, "tnA", []byte("managed"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewManager(k).RotateKey(ctx, "tnA", "admin@example.test", ModeHYOK, tc.ref, tc.url); !errors.Is(err, tc.want) {
				t.Fatalf("rotation error = %v, want %v", err, tc.want)
			}
			if after, err := k.Seal(ctx, "tnA", []byte("managed"), nil); err != nil ||
				strings.Split(after, ":")[1] != strings.Split(before, ":")[1] {
				t.Fatalf("a refused hyok rotation changed the active key: %q -> %q %v", before, after, err)
			}
		})
	}
	plain := testRingWithoutHYOK(t)
	if _, err := NewManager(plain).RotateKey(ctx, "tnA", "admin@example.test", ModeHYOK, inPolicy, kms.keyURL("tenant-a")); !errors.Is(err, tenantcrypto.ErrHYOKKeyRejected) {
		t.Fatalf("hyok was accepted without approved KMS CIDRs: %v", err)
	}
}

func testRingWithoutHYOK(t *testing.T) *Keyring {
	t.Helper()
	k, _ := newRing(t, func(context.Context, string) ([]byte, func(), error) { return []byte("token"), nil, nil })
	return k
}

// The keys REST route takes hyok with its KMS key and token reference,
// refuses a half-filled request, and answers every unusable key with one
// fixed message that names no reason (G7-1).
func TestHYOKRestRotationValidatesAndHidesTheReason(t *testing.T) {
	kms := newFakeTransit(t, "tenant-a-token")
	k := hyokRing(t, kms, "127.0.0.0/8", "tenant-a-token")
	srv := control.New(&config.Config{HTTPAddr: ":0", HSTSEnabled: true, HSTSMaxAge: time.Hour, AuthMode: "session"},
		logging.New(io.Discard, "error", "json"), nil, nil, nil, nil).WithKeyManager(NewManager(k))
	rotate := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/v1/security/keys/rotate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{TenantID: "tnA", UserID: "admin-a",
			Email: "admin@example.test", Permissions: map[string]bool{"security.keys": true}}))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	good := kms.keyURL("tenant-a")
	for _, tc := range []struct {
		name, body, want string
		code             int
	}{
		{"hyok without a key", `{"mode":"hyok","byok_ref":"vault:kv/tnA/t"}`, "hyok requires kms_key_url", http.StatusUnprocessableEntity},
		{"hyok without a token", `{"mode":"hyok","kms_key_url":"` + good + `"}`, "hyok requires kms_key_url", http.StatusUnprocessableEntity},
		{"a key url on byok", `{"mode":"byok","byok_ref":"vault:kv/tnA/t","kms_key_url":"` + good + `"}`, "kms_key_url applies to hyok only", http.StatusUnprocessableEntity},
		{"an unreachable key", `{"mode":"hyok","byok_ref":"vault:kv/tnA/t","kms_key_url":"https://192.0.2.9/v1/transit/keys/x"}`, "kms_key_url is not an approved, usable KMS key for this tenant", http.StatusUnprocessableEntity},
		{"a malformed key url", `{"mode":"hyok","byok_ref":"vault:kv/tnA/t","kms_key_url":"https://example.com/v1/secret/data/x"}`, "kms_key_url is not an approved, usable KMS key for this tenant", http.StatusUnprocessableEntity},
	} {
		rec := rotate(tc.body)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s: %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}
	rec := rotate(`{"mode":"hyok","byok_ref":"vault:kv/tnA/t","kms_key_url":"` + good + `"}`)
	var info tenantcrypto.KeyInfo
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &info) != nil || info.Mode != ModeHYOK ||
		info.KMSKeyURL != good || strings.Contains(rec.Body.String(), "vault:kv") {
		t.Fatalf("hyok rotation over REST: %d %s", rec.Code, rec.Body.String())
	}
}
