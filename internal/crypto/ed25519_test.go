// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEd25519RoundTrip(t *testing.T) {
	priv, pub, err := GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(priv, []byte("PRIVATE KEY")) || !bytes.Contains(pub, []byte("PUBLIC KEY")) {
		t.Fatal("keys must be PEM-encoded")
	}

	data := []byte("probectl license payload")
	sig, err := SignEd25519(priv, data)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyEd25519(pub, data, sig)
	if err != nil || !ok {
		t.Fatalf("valid signature must verify: ok=%v err=%v", ok, err)
	}

	// Tampered payload fails.
	if ok, _ := VerifyEd25519(pub, []byte("tampered"), sig); ok {
		t.Fatal("tampered payload must not verify")
	}
	// Tampered signature fails.
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0xff
	if ok, _ := VerifyEd25519(pub, data, bad); ok {
		t.Fatal("tampered signature must not verify")
	}
	// Wrong key fails.
	_, otherPub, err := GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyEd25519(otherPub, data, sig); ok {
		t.Fatal("wrong key must not verify")
	}
}

func TestEd25519ParseRejectsGarbage(t *testing.T) {
	if _, err := ParseEd25519PrivatePEM([]byte("not pem")); err == nil {
		t.Fatal("garbage private key must error")
	}
	if _, err := ParseEd25519PublicPEM([]byte("not pem")); err == nil {
		t.Fatal("garbage public key must error")
	}
	// An RSA key is not an Ed25519 key.
	rsaPEM, err := GenerateRSAKeyPEM(2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEd25519PrivatePEM(rsaPEM); err == nil {
		t.Fatal("rsa key must be rejected as ed25519")
	}
}

func TestEd25519SigningKeyFileRefusesPermissiveSymlinkAndEmptyFiles(t *testing.T) {
	private, _, err := GenerateEd25519KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	permissive := filepath.Join(dir, "permissive.key")
	if err := os.WriteFile(permissive, private, 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(permissive, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := LoadOrGenerateEd25519KeyFile(permissive); err == nil {
			t.Fatal("world-readable signing key was accepted")
		}
		if err := os.Chmod(permissive, 0o400); err != nil {
			t.Fatal(err)
		}
		if _, _, generated, err := LoadOrGenerateEd25519KeyFile(permissive); err != nil || generated {
			t.Fatalf("owner-read-only key must load without rotation: generated=%v err=%v", generated, err)
		}
	}
	link := filepath.Join(dir, "linked.key")
	if err := os.Symlink(permissive, link); err == nil {
		if _, _, _, err := LoadOrGenerateEd25519KeyFile(link); err == nil {
			t.Fatal("symlinked signing key was accepted")
		}
	}
	empty := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := LoadOrGenerateEd25519KeyFile(empty); err == nil {
		t.Fatal("empty existing key was silently rotated")
	}
}
