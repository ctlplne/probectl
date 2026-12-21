// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package tenantkeys

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
	"github.com/ctlplne/probectl/internal/testsupport"
)

// TestHYOKKeysStayInTheCustomersOpenBao (FX-48, F34) runs hold-your-own-key
// against a real OpenBao transit engine and the Postgres key chain. Each
// tenant's key lives in that KMS under a token that can use only its own key.
// A tenant cannot bind another tenant's key; each seals and opens its own
// values; revoking one tenant's token stops only its reads, a new token
// restores them, and deleting the key in the KMS makes its values unreadable
// for good. The chain row holds the key URL and token reference, never key
// material.
func TestHYOKKeysStayInTheCustomersOpenBao(t *testing.T) {
	base := strings.TrimRight(os.Getenv("PROBECTL_TEST_OPENBAO_URL"), "/")
	if base == "" && os.Getenv("PROBECTL_TEST_REQUIRE_OPENBAO") != "1" {
		testsupport.SkipOptIn(t, "PROBECTL_TEST_REQUIRE_OPENBAO", "provide the owned OpenBao TLS fixture for the hyok receipt")
	}
	ca, admin := os.Getenv("PROBECTL_TEST_OPENBAO_CA_FILE"), os.Getenv("PROBECTL_TEST_OPENBAO_ADMIN_TOKEN")
	if base == "" || ca == "" || admin == "" {
		t.Fatal("the OpenBao fixture requires its HTTPS URL, CA and provisioning token")
	}
	client, err := crypto.HardenedHTTPClientWithCAFile(5*time.Second, ca)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	kms := func(method, path string, body any) map[string]any {
		t.Helper()
		var payload []byte
		if body != nil {
			if payload, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(method, base+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Vault-Token", admin)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			t.Fatalf("OpenBao %s %s returned HTTP %d", method, path, resp.StatusCode)
		}
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	mount := "transit-hyok-" + uuid.NewString()[:8]
	kms(http.MethodPost, "/v1/sys/mounts/"+mount, map[string]string{"type": "transit"})
	t.Cleanup(func() { kms(http.MethodDelete, "/v1/sys/mounts/"+mount, nil) })
	for _, name := range []string{"tenant-a", "tenant-b"} {
		kms(http.MethodPost, "/v1/"+mount+"/keys/"+name, map[string]string{})
		policy := `path "` + mount + `/encrypt/` + name + `" { capabilities = ["update"] }
path "` + mount + `/decrypt/` + name + `" { capabilities = ["update"] }`
		kms(http.MethodPost, "/v1/sys/policies/acl/"+mount+"-"+name, map[string]string{"policy": policy})
	}
	issue := func(name string) string {
		out := kms(http.MethodPost, "/v1/auth/token/create", map[string]any{
			"policies": []string{mount + "-" + name}, "no_default_policy": true, "ttl": "10m"})
		auth, _ := out["auth"].(map[string]any)
		token, _ := auth["client_token"].(string)
		if token == "" {
			t.Fatal("OpenBao issued no token")
		}
		return token
	}

	pool := itPool(t)
	t.Cleanup(pool.Close)
	run := uuid.NewString()[:8]
	a, b := itTenant(t, pool, "hyok-a-"+run), itTenant(t, pool, "hyok-b-"+run)
	refA := "vault:secret/probectl/byok/" + a + "/kms-token"
	refB := "vault:secret/probectl/byok/" + b + "/kms-token"
	var mu sync.Mutex
	tokens := map[string]string{refA: issue("tenant-a"), refB: issue("tenant-b")}
	resolve := func(_ context.Context, ref string) ([]byte, func(), error) {
		mu.Lock()
		defer mu.Unlock()
		token, ok := tokens[ref]
		if !ok {
			return nil, nil, errors.New("unknown reference")
		}
		value := []byte(token)
		return value, func() { crypto.Zeroize(value) }, nil
	}
	ring, err := NewKeyring(NewPGStoreWithProviderPool(pool, pool), itMaster(t), resolve)
	if err != nil {
		t.Fatal(err)
	}
	ring.WithBYOKRefPolicy(NewBYOKRefPolicy("vault:secret/probectl/byok/{tenant}/"))
	if err := ring.EnableHYOK([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, ca, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	m := NewManager(ring)
	ctx := context.Background()
	keyURL := func(name string) string { return base + "/v1/" + mount + "/keys/" + name }

	if _, err := m.RotateKey(ctx, b, "admin@example.test", ModeHYOK, refB, keyURL("tenant-a")); !errors.Is(err, tenantcrypto.ErrHYOKKeyRejected) {
		t.Fatalf("tenant B bound tenant A's KMS key with its own token: %v", err)
	}
	for tenant, bind := range map[string][2]string{a: {refA, keyURL("tenant-a")}, b: {refB, keyURL("tenant-b")}} {
		info, err := m.RotateKey(ctx, tenant, "admin@example.test", ModeHYOK, bind[0], bind[1])
		if err != nil || info.Mode != ModeHYOK || info.KMSKeyURL != bind[1] {
			t.Fatalf("hyok rotation for %s: %+v %v", tenant, info, err)
		}
		// Read back through the key store's own login: the app role holds no
		// grant on tenant_keys (migration 0276).
		active, err := NewPGStoreWithProviderPool(pool, pool).ActiveVersion(ctx, tenant)
		if err != nil || active == nil || active.KMSKeyURL != bind[1] || active.BYOKRef != bind[0] || len(active.WrappedKEK) != 0 {
			t.Fatalf("the hyok row for %s: %+v %v", tenant, active, err)
		}
	}
	sealedA, err := ring.Seal(ctx, a, []byte("tenant A secret"), []byte("row"))
	if err != nil {
		t.Fatal(err)
	}
	sealedB, err := ring.Seal(ctx, b, []byte("tenant B secret"), []byte("row"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(tenant, sealed, want string) error {
		t.Helper()
		plain, err := ring.Open(ctx, tenant, sealed, []byte("row"))
		if err == nil && string(plain) != want {
			t.Fatalf("%s opened %q, want %q", tenant, plain, want)
		}
		return err
	}
	if open(a, sealedA, "tenant A secret") != nil || open(b, sealedB, "tenant B secret") != nil {
		t.Fatal("a tenant could not open its own hyok value")
	}
	if open(b, sealedA, "") == nil {
		t.Fatal("tenant B opened tenant A's hyok value")
	}

	kms(http.MethodPost, "/v1/auth/token/revoke", map[string]string{"token": tokens[refA]})
	if err := open(a, sealedA, ""); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("tenant A's revoked token still opened its value: %v", err)
	}
	if err := open(b, sealedB, "tenant B secret"); err != nil {
		t.Fatalf("revoking tenant A's token stopped tenant B: %v", err)
	}
	mu.Lock()
	tokens[refA] = issue("tenant-a")
	mu.Unlock()
	if err := open(a, sealedA, "tenant A secret"); err != nil {
		t.Fatalf("a new token for tenant A's key did not restore its reads: %v", err)
	}

	kms(http.MethodPost, "/v1/"+mount+"/keys/tenant-a/config", map[string]bool{"deletion_allowed": true})
	kms(http.MethodDelete, "/v1/"+mount+"/keys/tenant-a", nil)
	if err := open(a, sealedA, ""); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("a value sealed under a key the customer deleted still opened: %v", err)
	}
	if err := open(b, sealedB, "tenant B secret"); err != nil {
		t.Fatalf("deleting tenant A's key stopped tenant B: %v", err)
	}
}
