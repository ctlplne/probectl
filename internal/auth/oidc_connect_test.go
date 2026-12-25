// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package auth

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// Browsers find the sign-in service of the trial at localhost, and the server finds it at the name of its container.
// Whoever answers there still has to be the one that the issuer names.
func TestTheSignInServiceCanBeReachedAtAnotherAddress(t *testing.T) {
	ca, err := crypto.GenerateCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(host string) string {
		t.Helper()
		cert, key, err := ca.IssueServerCert(host, []string{host}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Host) }))
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	accounts, stranger := serve("accounts.example"), serve("stranger.example")
	for _, c := range []struct {
		name, issuer, connect, ask string
		answers                    bool
	}{
		{"the issuer, where it runs", "https://accounts.example:5556/dex", accounts, "https://accounts.example:5556/dex/keys", true},
		{"the issuer on the usual port", "https://accounts.example/dex", accounts, "https://accounts.example/dex/keys", true},
		{"somebody else at that address", "https://accounts.example:5556/dex", stranger, "https://accounts.example:5556/dex/keys", false},
		{"another host than the issuer goes its own way", "https://accounts.example:5556/dex", accounts, "https://127.0.0.1:1/keys", false},
	} {
		client, err := DeploymentIDPClient(caFile, c.issuer, c.connect)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := client.Get(c.ask)
		if err == nil {
			_ = answer.Body.Close()
		}
		if (err == nil) != c.answers {
			t.Errorf("%s: %v, want an answer: %t", c.name, err, c.answers)
		}
	}
}
