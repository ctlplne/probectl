// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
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

func readCertFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// Nobody looks after a server for years. Its certificate has to be renewed in time, from the same authority, or
// every browser and agent that trusts it loses it on one day.
func TestGenCertRenewKeepsACertificateValidForYears(t *testing.T) {
	dir := t.TempDir()
	hosts := []string{"probectl.example.com", "192.0.2.10"}
	start := time.Now()
	if err := renewCert(dir, hosts, start, io.Discard); err != nil {
		t.Fatal(err)
	}
	authority, first := readCertFile(t, dir, "ca.crt"), readCertFile(t, dir, "tls.crt")
	if info, err := os.Stat(filepath.Join(dir, certAuthorityKey)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the authority's key must be there for its owner alone: %v, %v", info, err)
	}

	for _, step := range []struct {
		name    string
		at      time.Time
		hosts   []string
		renewed bool
	}{
		{"half a year later", start.Add(180 * 24 * time.Hour), hosts, false},
		{"in the last third", start.Add(270 * 24 * time.Hour), hosts, true},
		{"the server has another name", start, []string{"other.example.com"}, true},
	} {
		if err := renewCert(dir, step.hosts, step.at, io.Discard); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		now := readCertFile(t, dir, "tls.crt")
		if renewed := !bytes.Equal(now, first); renewed != step.renewed {
			t.Fatalf("%s: renewed = %v, want %v", step.name, renewed, step.renewed)
		}
		first = now
		if !bytes.Equal(readCertFile(t, dir, "ca.crt"), authority) {
			t.Fatalf("%s: the authority changed, so everybody would have to trust a new one", step.name)
		}
		if _, err := crypto.ServerTLSConfig(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		pool, err := crypto.CertPoolFromPEM(authority)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(now)
		leaf, err := crypto.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: step.hosts[0], CurrentTime: leaf.NotBefore.Add(time.Hour)}); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if leaf.NotAfter.Sub(leaf.NotBefore) > 825*24*time.Hour {
			t.Fatalf("%s: Apple's systems refuse a certificate for more than 825 days", step.name)
		}
	}
}

// A company's own certificate has no authority key beside it: only the company can renew it.
func TestGenCertRenewLeavesAForeignCertificateAlone(t *testing.T) {
	dir := t.TempDir()
	if err := genCert([]string{dir}); err != nil {
		t.Fatal(err)
	}
	before := readCertFile(t, dir, "tls.crt")
	if err := renewCert(dir, []string{"another.example.com"}, time.Now().Add(400*24*time.Hour), io.Discard); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readCertFile(t, dir, "tls.crt"), before) {
		t.Fatal("gen-cert --renew replaced a certificate that it did not issue")
	}
}

func TestGenCertDays(t *testing.T) {
	for days, ok := range map[string]bool{"": true, "3650": true, "0": false, "3651": false, "ten": false} {
		t.Setenv("PROBECTL_CERT_DAYS", days)
		if err := genCert([]string{filepath.Join(t.TempDir(), "certs")}); (err == nil) != ok {
			t.Errorf("PROBECTL_CERT_DAYS=%q: %v", days, err)
		}
	}
}
