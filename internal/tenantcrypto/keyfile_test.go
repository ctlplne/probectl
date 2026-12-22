// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tenantcrypto

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// SEC-002: first boot generates and persists the KEK (0600); the second boot
// loads the SAME key, so values sealed before a restart still open after it.
func TestLoadOrGenerateKeyFileAtRestEncrypts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "envelope.key")

	kek1, generated, err := LoadOrGenerateKeyFile(path)
	if err != nil {
		t.Fatalf("first boot: %v", err)
	}
	if !generated {
		t.Fatal("first boot must report generated=true (operators log + back it up)")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, want 0600", fi.Mode().Perm())
		}
	}

	kek2, generated, err := LoadOrGenerateKeyFile(path)
	if err != nil || generated || kek2 != kek1 {
		t.Fatalf("second boot must LOAD the same key: gen=%v err=%v same=%v", generated, err, kek2 == kek1)
	}

	// The generated key drives a real sealer: seal → restart (new sealer from
	// the re-loaded file) → open.
	s1, err := NewEnvelopeSealer("file", kek1)
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	sealed, err := s1.Seal(context.Background(), "tenant-a", []byte("hook-secret"), nil)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if sealed == "hook-secret" {
		t.Fatal("PLAINTEXT AT REST: sealed value equals the plaintext")
	}
	s2, err := NewEnvelopeSealer("file", kek2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Open(context.Background(), "tenant-a", sealed, nil)
	if err != nil || string(got) != "hook-secret" {
		t.Fatalf("post-restart open: %q err=%v", got, err)
	}
}

// First boot writes the key through a temporary name. Whatever is already
// there, a link or a file others can read, must not receive the key.
func TestFirstBootKeyIsNotWrittenThroughAPlantedFile(t *testing.T) {
	for _, planted := range []string{"link", "open file"} {
		t.Run(planted, func(t *testing.T) {
			dir := t.TempDir()
			path, elsewhere := filepath.Join(dir, "envelope.key"), filepath.Join(dir, "elsewhere")
			if err := os.WriteFile(elsewhere, []byte("untouched"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, tmp := range []string{path + ".tmp", path + EnvelopeKeyIDSuffix + ".tmp"} {
				var err error
				if planted == "link" {
					err = os.Symlink(elsewhere, tmp)
				} else {
					err = os.WriteFile(tmp, nil, 0o644)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, generated, err := LoadOrGenerateKeyFile(path); err != nil || !generated {
				t.Fatalf("first boot = generated %t, %v", generated, err)
			}
			if _, err := LoadOrPersistKeyID(path, "k1"); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(elsewhere); err != nil || string(got) != "untouched" {
				t.Fatalf("the planted target now holds %d bytes (%v)", len(got), err)
			}
			for _, p := range []string{path, path + EnvelopeKeyIDSuffix} {
				if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
					t.Fatalf("%s is %v (%v), want an owner-only regular file", filepath.Base(p), fi.Mode(), err)
				}
			}
		})
	}
}

func TestLoadExistingKeyFileDoesNotGenerate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "envelope.key")
	if _, err := LoadExistingKeyFile(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing existing key file must be not-exist, got %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("LoadExistingKeyFile must not create %s; stat err=%v", path, err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("LoadExistingKeyFile must not create parent dir %s; stat err=%v", filepath.Dir(path), err)
	}
}

func TestLoadExistingKeyFileReadsValidKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "envelope.key")
	kek := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.WriteFile(path, []byte("  "+kek+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadExistingKeyFile(path)
	if err != nil {
		t.Fatalf("load existing key: %v", err)
	}
	if got != kek {
		t.Fatalf("loaded key = %q, want trimmed %q", got, kek)
	}
}

func TestExistingKeyFileRejectsBroadPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are unavailable")
	}
	path := filepath.Join(t.TempDir(), "envelope.key")
	kek := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.WriteFile(path, []byte(kek+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateKeyFile(path); err == nil {
		t.Fatal("existing 0644 deployment KEK was accepted at startup")
	}
	if _, err := LoadExistingKeyFile(path); err == nil {
		t.Fatal("existing 0644 deployment KEK was accepted on restore")
	}
}

func TestExistingKeyFileRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliably available")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target.key")
	link := filepath.Join(dir, "envelope.key")
	kek := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.WriteFile(target, []byte(kek+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateKeyFile(link); err == nil {
		t.Fatal("symlinked deployment KEK was accepted at startup")
	}
	if _, err := LoadExistingKeyFile(link); err == nil {
		t.Fatal("symlinked deployment KEK was accepted on restore")
	}
}

func TestLoadKeyFileRejectsEmptyPath(t *testing.T) {
	if _, _, err := LoadOrGenerateKeyFile(""); err == nil {
		t.Fatal("LoadOrGenerateKeyFile must reject an empty path")
	}
	if _, err := LoadExistingKeyFile(""); err == nil {
		t.Fatal("LoadExistingKeyFile must reject an empty path")
	}
}

// RTO-16: the KEK id is pinned in a sidecar beside the key file and the sidecar
// is AUTHORITATIVE, so a fresh-host restore reloads the SAME id instead of
// renumbering to the boot default and leaving the restored dv1 values
// unopenable.
func TestLoadOrPersistKeyIDPinsTheSealingID(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "envelope.key")

	// First boot: no sidecar yet — the resolved id is persisted and returned.
	id, err := LoadOrPersistKeyID(keyFile, "host-a")
	if err != nil {
		t.Fatalf("first LoadOrPersistKeyID: %v", err)
	}
	if id != "host-a" {
		t.Fatalf("first boot id = %q, want host-a", id)
	}
	if _, err := os.Stat(keyFile + EnvelopeKeyIDSuffix); err != nil {
		t.Fatalf("sidecar not persisted: %v", err)
	}

	// A later boot that resolves a DIFFERENT default (e.g. the operator forgot
	// PROBECTL_ENVELOPE_KEY_ID on the restored host) must NOT renumber: the
	// sidecar that named the sealing id wins.
	got, err := LoadOrPersistKeyID(keyFile, "wrong-boot-default")
	if err != nil {
		t.Fatalf("second LoadOrPersistKeyID: %v", err)
	}
	if got != "host-a" {
		t.Fatalf("reloaded id = %q, want the pinned host-a (never the boot default)", got)
	}
}

func TestLoadOrPersistKeyIDEmptyPathIsPassthrough(t *testing.T) {
	id, err := LoadOrPersistKeyID("", "env-provided")
	if err != nil {
		t.Fatalf("empty path: %v", err)
	}
	if id != "env-provided" {
		t.Fatalf("empty path id = %q, want env-provided (env-KEK path is untouched)", id)
	}
}

// A corrupt/truncated key file must REFUSE (fail closed), not seal weakly.
func TestLoadKeyFileRejectsMalformedAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "envelope.key")
	if err := os.WriteFile(path, []byte("bm90LTMyLWJ5dGVz\n"), 0o600); err != nil { // "not-32-bytes"
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateKeyFile(path); err == nil {
		t.Fatal("short KEK must be rejected")
	}
	if err := os.WriteFile(path, []byte("!!not base64!!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrGenerateKeyFile(path); err == nil {
		t.Fatal("non-base64 KEK must be rejected")
	}
	if _, err := LoadExistingKeyFile(path); err == nil {
		t.Fatal("LoadExistingKeyFile must reject malformed key material")
	}
}
