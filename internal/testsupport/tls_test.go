// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsupport

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

func TestATestServerShowsItsOwnCertificateToAnAddress(t *testing.T) {
	ca, err := crypto.GenerateCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key, err := ca.IssueServerCert("target", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string, body []byte) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	config, err := crypto.ServerTLSConfig(file("tls.crt", certificate), file("tls.key", key))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	StartTLS(t, server, config)
	defer server.Close()
	client, err := crypto.HardenedHTTPClientWithCAFile(5*time.Second, file("ca.crt", ca.CertPEM()))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("it answers %s", response.Status)
	}
	if shown := server.Certificate().Subject.CommonName; shown != "target" {
		t.Fatalf("it says that it shows the certificate of %q", shown)
	}
}
