// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tenantcrypto

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ctlplne/probectl/internal/crypto"
)

// LoadOrGenerateKeyFile makes at-rest encryption the DEFAULT, not an opt-in
// (SEC-002): it returns the base64 KEK stored at path, generating and
// persisting one (0600, parent 0700) on first boot when the file does not
// exist. The shipped compose recipe points PROBECTL_ENVELOPE_KEY_FILE at a
// named volume so a fresh deployment encrypts from its first write — no
// silent keyless passthrough. An explicit PROBECTL_ENVELOPE_KEY (e.g. from a
// KMS/secret manager) always wins over the file; see docs/hardening.md.
//
// generated reports whether this call created the key (callers log it loudly
// — losing the file means sealed values become unreadable, so operators must
// back it up like any key material).
func LoadOrGenerateKeyFile(path string) (kekB64 string, generated bool, err error) {
	if path == "" {
		return "", false, fmt.Errorf("tenantcrypto: empty key file path")
	}
	if b, rerr := readPrivateKeyFile(path); rerr == nil {
		kek := strings.TrimSpace(string(b))
		if derr := validKEK(kek); derr != nil {
			return "", false, fmt.Errorf("tenantcrypto: key file %s: %w", path, derr)
		}
		return kek, false, nil
	} else if !os.IsNotExist(rerr) {
		return "", false, fmt.Errorf("tenantcrypto: read key file: %w", rerr)
	}
	// First boot: generate a 32-byte KEK through internal/crypto (guardrail 3)
	// and persist it atomically with owner-only permissions.
	raw, err := crypto.Random(32)
	if err != nil {
		return "", false, fmt.Errorf("tenantcrypto: generate KEK: %w", err)
	}
	kek := base64.StdEncoding.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, fmt.Errorf("tenantcrypto: key dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(kek+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("tenantcrypto: write key file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", false, fmt.Errorf("tenantcrypto: persist key file: %w", err)
	}
	return kek, true, nil
}

// LoadExistingKeyFile reads an already-provisioned deployment KEK. It never
// creates parent directories and never mints key material; restore/backup paths
// use this so a node missing the original KEK fails closed without leaving a
// brand-new wrong key at the expected path.
func LoadExistingKeyFile(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("tenantcrypto: empty key file path")
	}
	b, err := readPrivateKeyFile(path)
	if err != nil {
		return "", fmt.Errorf("tenantcrypto: read key file: %w", err)
	}
	kek := strings.TrimSpace(string(b))
	if derr := validKEK(kek); derr != nil {
		return "", fmt.Errorf("tenantcrypto: key file %s: %w", path, derr)
	}
	return kek, nil
}

// readPrivateKeyFile checks the actual opened file as well as the path. An
// existing deployment KEK must never be loaded from a link or a file readable
// by another local account (docs/guardrails.md G7-6).
func readPrivateKeyFile(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || (runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("tenantcrypto: key file must be regular and deny group and other access")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) ||
		(runtime.GOOS != "windows" && after.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("tenantcrypto: key file changed or has unsafe permissions")
	}
	return io.ReadAll(f)
}

// EnvelopeKeyIDSuffix is the sidecar extension beside a file-based deployment
// KEK that pins the key-id its data was sealed under (RTO-16).
const EnvelopeKeyIDSuffix = ".id"

// LoadOrPersistKeyID returns the deployment envelope key-id for a file-based
// KEK, pinning it in a sidecar beside the key file. If the sidecar already
// exists it is AUTHORITATIVE — it names the id that sealed the at-rest data, so
// a fresh-host restore reloads that same id instead of silently renumbering to
// the boot default and leaving the restored dv1 values unopenable (RTO-16).
// Otherwise resolvedID is persisted and returned.
//
// The id is not secret (it is stamped in the clear in every dv1 value and every
// .pbk container header); the sidecar only makes it survive a restore. Change
// the active id through the envelope-rewrap workflow, which re-seals under the
// new id — never by editing env in place, which would strand the sealed data.
func LoadOrPersistKeyID(keyFilePath, resolvedID string) (string, error) {
	if keyFilePath == "" {
		return resolvedID, nil
	}
	sidecar := keyFilePath + EnvelopeKeyIDSuffix
	if b, rerr := os.ReadFile(sidecar); rerr == nil {
		if id := strings.TrimSpace(string(b)); id != "" {
			return id, nil
		}
	} else if !os.IsNotExist(rerr) {
		return "", fmt.Errorf("tenantcrypto: read key-id sidecar: %w", rerr)
	}
	if err := os.MkdirAll(filepath.Dir(sidecar), 0o700); err != nil {
		return "", fmt.Errorf("tenantcrypto: key dir: %w", err)
	}
	tmp := sidecar + ".tmp"
	if err := os.WriteFile(tmp, []byte(resolvedID+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("tenantcrypto: write key-id sidecar: %w", err)
	}
	if err := os.Rename(tmp, sidecar); err != nil {
		return "", fmt.Errorf("tenantcrypto: persist key-id sidecar: %w", err)
	}
	return resolvedID, nil
}

// validKEK enforces the 32-byte base64 contract before anything seals with it.
func validKEK(kekB64 string) error {
	raw, err := base64.StdEncoding.DecodeString(kekB64)
	if err != nil {
		return fmt.Errorf("KEK is not valid base64: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("KEK must decode to 32 bytes, got %d", len(raw))
	}
	return nil
}
