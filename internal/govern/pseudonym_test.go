// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package govern

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/crypto"
	"github.com/ctlplne/probectl/internal/tenantcrypto"
)

func hashPolicy(key []byte) Policy {
	return Policy{RedactFrom: ClassPII, Strategies: map[Class]Strategy{ClassPII: StrategyHash}, pseudonymKey: key}
}

func testKey(t *testing.T) []byte {
	t.Helper()
	key, err := crypto.Random(pseudonymKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestPseudonymsAreKeyedPerTenant (FX-48, F34): one tenant's key gives one
// value one token however it is spelled; another tenant's key gives an
// unrelated token; no key gives [redacted], never an unkeyed digest.
func TestPseudonymsAreKeyedPerTenant(t *testing.T) {
	red, blue := hashPolicy(testKey(t)), hashPolicy(testKey(t))
	first := red.maskValue(CatIPAddress, "203.0.113.42", StrategyHash)
	if !strings.HasPrefix(first, "hmac:") || len(first) != len("hmac:")+32 || strings.Contains(first, "203.0.113") {
		t.Fatalf("token shape: %q", first)
	}
	if again := red.maskValue(CatIPAddress, " 203.0.113.42 ", StrategyHash); again != first {
		t.Fatalf("the same address got two tokens: %q, %q", first, again)
	}
	if mapped := red.maskValue(CatIPAddress, "::ffff:203.0.113.42", StrategyHash); mapped != first {
		t.Fatalf("a v4-mapped spelling got another token: %q", mapped)
	}
	if other := blue.maskValue(CatIPAddress, "203.0.113.42", StrategyHash); other == first {
		t.Fatal("two tenants' keys gave the same token")
	}
	if a, b := red.maskValue(CatEmail, "Ada@Example.com", StrategyHash), red.maskValue(CatEmail, "ada@example.com", StrategyHash); a != b {
		t.Fatalf("case changed an email's token: %q, %q", a, b)
	}
	if a, b := red.maskValue(CatMAC, "00-1A-2B-3C-4D-5E", StrategyHash), red.maskValue(CatMAC, "00:1a:2b:3c:4d:5e", StrategyHash); a != b {
		t.Fatalf("spelling changed a MAC's token: %q, %q", a, b)
	}
	if got := hashPolicy(nil).maskValue(CatIPAddress, "203.0.113.42", StrategyHash); got != "[redacted]" {
		t.Fatalf("no key must write [redacted]: %q", got)
	}
	if got := red.maskValue(CatIPAddress, "", StrategyHash); got != "" {
		t.Fatalf("an empty value stays empty: %q", got)
	}
}

// TestHashStrategyReachesRowsLinesAndText: every masking path that carries a
// Policy (rows, JSONL exports, telemetry text) gives the keyed token.
func TestHashStrategyReachesRowsLinesAndText(t *testing.T) {
	pol := hashPolicy(testKey(t))
	want := pol.maskValue(CatIPAddress, "198.51.100.7", StrategyHash)
	row := map[string]any{"src_ip": "198.51.100.7", "proto": "tcp"}
	RedactRow(pol, row)
	if row["src_ip"] != want || row["proto"] != "tcp" {
		t.Fatalf("row: %+v (want %s)", row, want)
	}
	line := RedactJSONL(pol, []byte(`{"dst_ip":"198.51.100.7"}`+"\n"))
	var decoded map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(line), &decoded); err != nil || decoded["dst_ip"] != want {
		t.Fatalf("jsonl: %s, %v", line, err)
	}
	email := pol.maskValue(CatEmail, "ada@example.com", StrategyHash)
	if got := RedactTelemetryText(pol, "login failed for ada@example.com"); !strings.Contains(got, email) || strings.Contains(got, "ada@") {
		t.Fatalf("text: %q (want %s)", got, email)
	}
}

func TestParseStrategiesRefusesNoneRestrictedAndUnknownValues(t *testing.T) {
	got, err := ParseStrategies(map[string]string{"pii": "HASH", "confidential": "drop", "internal": "partial"})
	if err != nil || got[ClassPII] != StrategyHash || got[ClassConfidential] != StrategyDrop || got[ClassInternal] != StrategyPartial {
		t.Fatalf("valid strategies: %+v, %v", got, err)
	}
	for _, bad := range []map[string]string{
		{"pii": "none"}, {"restricted": "hash"}, {"pii": "sha256"}, {"secret": "drop"},
	} {
		if _, err := ParseStrategies(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if got, err := ParseStrategies(nil); err != nil || got != nil {
		t.Fatalf("empty: %+v, %v", got, err)
	}
	if got := scanStrategies([]byte(`{"pii":"hash","restricted":"none","public":"bogus"}`)); len(got) != 1 || got[ClassPII] != StrategyHash {
		t.Fatalf("stored strategies were not read leniently: %+v", got)
	}
}

// TestPseudonymKeySealsAndOpensUnderTheTenant: the key is sealed through
// tenantcrypto with its column binding, opens only for its own tenant, and
// round-trips the keyless dev passthrough as text.
func TestPseudonymKeySealsAndOpensUnderTheTenant(t *testing.T) {
	ctx := context.Background()
	tenantcrypto.Reset()
	t.Cleanup(tenantcrypto.Reset)
	plain, err := newSealedPseudonymKey(ctx, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if key, ok, err := OpenPseudonymKey(ctx, "00000000-0000-4000-8000-000000000001", plain); err != nil || !ok || len(key) != pseudonymKeyBytes {
		t.Fatalf("keyless dev round trip: %d bytes, %v, %v", len(key), ok, err)
	}

	sealer, err := tenantcrypto.NewEnvelopeSealer("test", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	tenantcrypto.SetPrimary(sealer)
	sealed, err := newSealedPseudonymKey(ctx, "00000000-0000-4000-8000-000000000001")
	if err != nil || !strings.HasPrefix(sealed, "dv1:") {
		t.Fatalf("sealed key: %q, %v", sealed, err)
	}
	if _, ok, err := OpenPseudonymKey(ctx, "00000000-0000-4000-8000-000000000001", sealed); err != nil || !ok {
		t.Fatalf("own tenant cannot open its key: %v, %v", ok, err)
	}
	if _, _, err := OpenPseudonymKey(ctx, "00000000-0000-4000-8000-000000000002", sealed); err == nil {
		t.Fatal("another tenant opened the key")
	}
	if _, ok, err := OpenPseudonymKey(ctx, "00000000-0000-4000-8000-000000000001", ""); err != nil || ok {
		t.Fatalf("no key: %v, %v", ok, err)
	}
}
