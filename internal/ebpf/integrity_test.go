// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ebpf

import (
	"strings"
	"testing"
)

// U-014: a pristine object passes; ANY corruption refuses the load.
func TestVerifyObjectDigestTamper(t *testing.T) {
	obj := []byte{0x7f, 'E', 'L', 'F', 1, 2, 3, 4, 5, 6, 7, 8}
	want := ObjectDigest(obj)

	if err := verifyObjectDigest("l4flow", obj, want); err != nil {
		t.Fatalf("pristine object refused: %v", err)
	}

	// Corrupt one byte: the load must refuse with a tamper-class error.
	tampered := append([]byte(nil), obj...)
	tampered[5] ^= 0xff
	err := verifyObjectDigest("l4flow", tampered, want)
	if err == nil {
		t.Fatal("tampered object passed verification")
	}
	if !isTampered(err) {
		t.Fatalf("want a tamper-class error, got %T: %v", err, err)
	}
	for _, frag := range []string{"l4flow", "mismatch", "refusing"} {
		if !strings.Contains(err.Error(), frag) {
			t.Errorf("error should mention %q: %v", frag, err)
		}
	}

	// Truncation is tampering too.
	if err := verifyObjectDigest("l4flow", obj[:4], want); err == nil || !isTampered(err) {
		t.Fatalf("truncated object must refuse: %v", err)
	}
}

// Integrity is never silently skipped: a program missing from the build-time
// manifest refuses to load (fail closed), with the regeneration hint.
func TestVerifyObjectDigestMissingManifestFailsClosed(t *testing.T) {
	err := verifyObjectDigest("sslsniff", []byte{1, 2, 3}, "")
	if err == nil || !isTampered(err) {
		t.Fatalf("missing manifest entry must refuse: %v", err)
	}
	if !strings.Contains(err.Error(), "make ebpf-agent") {
		t.Errorf("error should hint at regeneration: %v", err)
	}
}

// The digest is the canonical lowercase hex SHA-256 (what gendigests writes).
func TestObjectDigestShape(t *testing.T) {
	d := ObjectDigest([]byte("x"))
	if len(d) != 64 || strings.ToLower(d) != d {
		t.Fatalf("digest shape: %q", d)
	}
}

// The manifest report joins every manifest row with the object this binary
// links: a row for the other architecture has no embedded digest, and a linked
// object the manifest misses shows the empty row the loader refuses on.
func TestObjectIntegrityJoinsManifestWithLinkedObjects(t *testing.T) {
	flow, tls := []byte("flow object"), []byte("tls object")
	got := objectIntegrity(
		map[string]string{"l4flow": ObjectDigest(flow), "sslsniff_x86": "stale-row"},
		map[string][]byte{"l4flow": flow, "sslsniff_arm64": tls},
	)
	want := []ObjectIntegrity{
		{Name: "l4flow", Manifest: ObjectDigest(flow), Embedded: ObjectDigest(flow)},
		{Name: "sslsniff_arm64", Manifest: "", Embedded: ObjectDigest(tls)},
		{Name: "sslsniff_x86", Manifest: "stale-row", Embedded: ""},
	}
	if len(got) != len(want) {
		t.Fatalf("rows = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
