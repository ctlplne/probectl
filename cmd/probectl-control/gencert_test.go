// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenCertIfMissingKeepsCompleteBundle(t *testing.T) {
	dir := t.TempDir()
	if err := genCert([]string{"--if-missing", dir}); err != nil {
		t.Fatalf("first gen-cert: %v", err)
	}

	before := make(map[string][]byte)
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read first %s: %v", name, err)
		}
		before[name] = body
	}

	if err := genCert([]string{"--if-missing", dir}); err != nil {
		t.Fatalf("second gen-cert: %v", err)
	}
	for name, want := range before {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read second %s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s changed even though the complete bundle already existed", name)
		}
	}
}

func TestGenCertIfMissingRejectsIncompleteBundle(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	original := []byte("operator certificate")
	if err := os.WriteFile(certPath, original, 0o600); err != nil {
		t.Fatal(err)
	}

	err := genCert([]string{"--if-missing", dir})
	if err == nil || !strings.Contains(err.Error(), "incomplete certificate bundle") {
		t.Fatalf("gen-cert error = %v, want incomplete-bundle refusal", err)
	}
	got, readErr := os.ReadFile(certPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("gen-cert changed the existing certificate while rejecting a partial bundle")
	}
	for _, name := range []string{"tls.key", "ca.crt"} {
		if _, statErr := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(statErr) {
			t.Fatalf("%s was created while rejecting a partial bundle; stat error = %v", name, statErr)
		}
	}
}

func TestGenCertRefusesExistingOutputsWithoutClobber(t *testing.T) {
	for _, entry := range []string{"symlink", "regular"} {
		t.Run(entry, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "certs")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(root, "victim")
			const original = "operator data"
			if err := os.WriteFile(victim, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			cert := filepath.Join(dir, "tls.crt")
			if entry == "symlink" {
				if err := os.Symlink(victim, cert); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(cert, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := genCert([]string{dir}); err == nil {
				t.Fatal("gen-cert replaced an existing output entry")
			}
			for _, path := range []string{victim, cert} {
				body, err := os.ReadFile(path)
				if err != nil || string(body) != original {
					t.Fatalf("existing file %s changed: %q, %v", path, body, err)
				}
			}
			for _, name := range []string{"tls.key", "ca.crt"} {
				if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
					t.Fatalf("%s created after refusal: %v", name, err)
				}
			}
		})
	}
}
