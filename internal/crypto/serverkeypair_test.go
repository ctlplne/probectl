// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeServerPair puts a certificate for name and its key where a listener reads them, dated at.
func writeServerPair(t *testing.T, ca *CA, dir, name string, at time.Time) {
	t.Helper()
	cert, key, err := ca.IssueServerCert(name, []string{name}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string][]byte{"tls.crt": cert, "tls.key": key} {
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// A certificate that is renewed while the server runs has to be the one that clients get, or the listener
// goes on with a certificate that expires under it until somebody restarts it.
func TestAListenerTakesUpARenewedCertificate(t *testing.T) {
	ca, err := GenerateCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	start := time.Now()
	writeServerPair(t, ca, dir, "first.example", start)
	cfg, err := ServerTLSConfig(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := newServerKeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	clock := start
	pair.now, pair.checked = func() time.Time { return clock }, start
	cfg.GetCertificate = pair.GetCertificate

	listener, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { _ = conn.(*tls.Conn).Handshake(); _ = conn.Close() }(conn)
		}
	}()
	pool, err := CertPoolFromPEM(ca.CertPEM())
	if err != nil {
		t.Fatal(err)
	}
	// served is the name on the certificate that a client gets now.
	served := func() string {
		t.Helper()
		for _, name := range []string{"first.example", "second.example"} {
			conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS13})
			if err == nil {
				_ = conn.Close()
				return name
			}
		}
		t.Fatal("neither certificate is served")
		return ""
	}

	if got := served(); got != "first.example" {
		t.Fatalf("served %s before the renewal", got)
	}
	writeServerPair(t, ca, dir, "second.example", start.Add(time.Minute))
	if got := served(); got != "first.example" {
		t.Fatalf("the files were read again within %s", serverKeyPairCheck)
	}
	clock = clock.Add(serverKeyPairCheck)
	if got := served(); got != "second.example" {
		t.Fatalf("a client still gets the certificate for %s after the renewal", got)
	}

	// Half of a renewal: the certificate is new and its key is not there yet.
	other, _, err := ca.IssueServerCert("third.example", []string{"third.example"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), other, 0o600); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(serverKeyPairCheck)
	if got := served(); got != "second.example" {
		t.Fatalf("half of a renewal is served: %s", got)
	}
	// The other half arrives.
	writeServerPair(t, ca, dir, "first.example", start.Add(3*time.Minute))
	clock = clock.Add(serverKeyPairCheck)
	if got := served(); got != "first.example" {
		t.Fatalf("a renewal that arrived in two halves is not taken up: %s", got)
	}
}

func TestAListenerRefusesToStartWithoutAPair(t *testing.T) {
	if _, err := ServerTLSConfig(filepath.Join(t.TempDir(), "tls.crt"), filepath.Join(t.TempDir(), "tls.key")); err == nil {
		t.Fatal("a listener without a certificate must not start")
	}
}

// A flow collector beside the control plane asks for "control", a browser for the company's name: each has to get a
// certificate for the name that it asked for, and whoever asks for nothing gets the company's.
func TestAListenerServesASecondNameWithItsOwnCertificate(t *testing.T) {
	ca, err := GenerateCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	front, inside := t.TempDir(), t.TempDir()
	writeServerPair(t, ca, front, "probectl.example.com", time.Now())
	writeServerPair(t, ca, inside, "control", time.Now())
	cfg, err := ServerTLSConfig(filepath.Join(front, "tls.crt"), filepath.Join(front, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := AddServerCertificate(cfg, filepath.Join(inside, "tls.crt"), filepath.Join(inside, "tls.key")); err != nil {
		t.Fatal(err)
	}
	for asked, want := range map[string]string{
		"control": "control", "probectl.example.com": "probectl.example.com", "": "probectl.example.com", "somebody.else": "probectl.example.com",
	} {
		cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: asked})
		if err != nil {
			t.Fatal(err)
		}
		if got := cert.Leaf.DNSNames[0]; got != want {
			t.Errorf("who asks for %q gets the certificate for %s, not %s", asked, got, want)
		}
	}
	if err := AddServerCertificate(cfg, filepath.Join(t.TempDir(), "tls.crt"), filepath.Join(inside, "tls.key")); err == nil {
		t.Error("a second certificate that is not there must stop the start")
	}
}
