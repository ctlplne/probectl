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

// parsedCerts are the certificates in a PEM file, in their order.
func parsedCerts(t *testing.T, data []byte) (out []*x509.Certificate) {
	t.Helper()
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := crypto.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cert)
	}
	return out
}

// Nobody looks after a server for years. Its certificate has to be renewed in time, from the same authority, or
// every browser and agent that trusts it loses it on one day.
func TestGenCertRenewKeepsACertificateValidForYears(t *testing.T) {
	root := t.TempDir()
	hosts := []string{"probectl.example.com", "192.0.2.10"}
	b := ownBundle{dir: filepath.Join(root, "front"), caKey: filepath.Join(root, "apart", certAuthorityKey), hosts: hosts}
	start := time.Now()
	if err := b.renew(start, io.Discard); err != nil {
		t.Fatal(err)
	}
	authority, last := readCertFile(t, b.dir, "ca.crt"), readCertFile(t, b.dir, "tls.crt")
	if info, err := os.Stat(b.caKey); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the authority's key must be there for its owner alone: %v, %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(b.dir, certAuthorityKey)); !os.IsNotExist(err) {
		t.Fatalf("the authority's key lies where the server reads its certificate (DPR-1352): %v", err)
	}

	for _, step := range []struct {
		name            string
		at              time.Time
		hosts           []string
		renewed, anyNew bool
	}{
		{"half a year later", start.Add(180 * 24 * time.Hour), hosts, false, false},
		{"in the last third", start.Add(270 * 24 * time.Hour), hosts, true, false},
		{"one of its names is enough", start, hosts[:1], false, false},
		{"the server has another name", start, []string{"other.example.com"}, true, true},
		{"it is known by its address alone", start, []string{"192.0.2.77"}, true, true},
	} {
		b.hosts = step.hosts
		if err := b.renew(step.at, io.Discard); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		now := readCertFile(t, b.dir, "tls.crt")
		if renewed := !bytes.Equal(now, last); renewed != step.renewed {
			t.Fatalf("%s: renewed = %v, want %v", step.name, renewed, step.renewed)
		}
		if anyNew := !bytes.Equal(readCertFile(t, b.dir, "ca.crt"), authority); anyNew != step.anyNew {
			t.Fatalf("%s: a new authority = %v, want %v: everybody has to trust it anew", step.name, anyNew, step.anyNew)
		}
		last, authority = now, readCertFile(t, b.dir, "ca.crt")
		if _, err := crypto.ServerTLSConfig(filepath.Join(b.dir, "tls.crt"), filepath.Join(b.dir, "tls.key")); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		sent := parsedCerts(t, now)
		if len(sent) != 2 || !bytes.Equal(sent[1].Raw, parsedCerts(t, authority)[0].Raw) {
			t.Fatalf("%s: the server sends %d certificates, want its own and the authority's (DPR-1351)", step.name, len(sent))
		}
		pool, err := crypto.CertPoolFromPEM(authority)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sent[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: step.hosts[0], CurrentTime: sent[0].NotBefore.Add(time.Hour)}); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if sent[0].NotAfter.Sub(sent[0].NotBefore) > 825*24*time.Hour {
			t.Fatalf("%s: Apple's systems refuse a certificate for more than 825 days", step.name)
		}
	}
}

// People put the authority of their server into the trust store of their computers. It must not be good for
// anything but that server (DPR-1352).
func TestTheServersAuthoritySignsForItAlone(t *testing.T) {
	for _, tc := range []struct{ hosts, allowed, refused []string }{
		{[]string{"probectl.example.com"}, []string{"probectl.example.com"}, []string{"bank.example.com", "example.com", "192.0.2.10", "2001:db8::1"}},
		{[]string{"192.0.2.10"}, []string{"192.0.2.10"}, []string{"192.0.2.11", "probectl.example.com", "2001:db8::1"}},
		{[]string{"2001:db8::1"}, []string{"2001:db8::1"}, []string{"2001:db8::2", "192.0.2.10", "example.com"}},
	} {
		ca, err := crypto.GenerateCAFor("probectl on "+tc.hosts[0], tc.hosts, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range tc.allowed {
			if !ca.MaySignFor([]string{host}) {
				t.Errorf("the authority of %v may not sign for %s", tc.hosts, host)
			}
		}
		for _, host := range tc.refused {
			if ca.MaySignFor([]string{host}) || ca.MaySignFor([]string{tc.hosts[0], host}) {
				t.Errorf("the authority of %v may sign for %s", tc.hosts, host)
			}
		}
	}
}

// Installations from before the authority was sent along keep their certificate, so that agents which trust
// nothing but it can learn whom to trust next (DPR-1351).
func TestAServerFromBeforeSendsItsAuthorityFromNowOn(t *testing.T) {
	dir := t.TempDir()
	if err := genCert([]string{dir}); err != nil {
		t.Fatal(err)
	}
	ca, own := readCertFile(t, dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parsedCerts(t, readCertFile(t, dir, "tls.crt"))[0].Raw})
	path := filepath.Join(dir, "tls.crt")
	if err := os.WriteFile(path, own, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := genCert([]string{"--if-missing", dir}); err != nil {
			t.Fatal(err)
		}
		if got := readCertFile(t, dir, "tls.crt"); !bytes.Equal(got, append(bytes.Clone(own), ca...)) {
			t.Fatalf("tls.crt is now\n%s", got)
		}
	}
	// What somebody else issued stays as it is.
	other, err := crypto.GenerateCA("company", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := other.IssueServerCert("server", []string{"probectl.example.com"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := genCert([]string{"--if-missing", dir}); err != nil || !bytes.Equal(readCertFile(t, dir, "tls.crt"), foreign) {
		t.Fatalf("a certificate of somebody else was changed (%v)", err)
	}
}

// A company's own certificate has no authority key beside it: only the company can renew it.
func TestGenCertRenewLeavesAForeignCertificateAlone(t *testing.T) {
	dir := t.TempDir()
	if err := genCert([]string{dir}); err != nil {
		t.Fatal(err)
	}
	before := readCertFile(t, dir, "tls.crt")
	b := ownBundle{dir: dir, caKey: filepath.Join(dir, certAuthorityKey), hosts: []string{"another.example.com"}}
	if err := b.renew(time.Now().Add(400*24*time.Hour), io.Discard); err != nil {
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
