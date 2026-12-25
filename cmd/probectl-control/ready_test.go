// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

// The health check has to say "ready" for the control plane beside it, under any certificate that a company
// may have, and for nobody who shows another one.
func TestReadyAsksTheServerBesideIt(t *testing.T) {
	ca, err := crypto.GenerateCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	write := func(hosts ...string) (cert, key string) {
		t.Helper()
		certPEM, keyPEM, err := ca.IssueServerCert("probectl", hosts, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
		for path, body := range map[string][]byte{cert: certPEM, key: keyPEM} {
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return cert, key
	}
	status := http.StatusOK
	for _, names := range [][]string{{"probectl.example.com"}, {"*.example.com"}, {"192.0.2.10"}} {
		cert, key := write(names...)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" {
				t.Errorf("asked for %s", r.URL.Path)
			}
			w.WriteHeader(status)
		}))
		cfg, err := crypto.ServerTLSConfig(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		// As the control plane listens. httptest's own way would add a certificate of its own.
		srv.Listener = tls.NewListener(srv.Listener, cfg)
		srv.Start()
		t.Cleanup(srv.Close)
		settings := map[string]string{"PROBECTL_HTTP_ADDR": strings.TrimPrefix(srv.URL, "http://"), "PROBECTL_TLS_CERT_FILE": cert}
		getenv := func(key string) string { return settings[key] }
		if err := runReady(getenv); err != nil {
			t.Errorf("%v: %v", names, err)
		}
		status = http.StatusServiceUnavailable
		if err := runReady(getenv); err == nil || !strings.Contains(err.Error(), "503") {
			t.Errorf("%v: a control plane without its database counts as ready: %v", names, err)
		}
		status = http.StatusOK
		settings["PROBECTL_TLS_CERT_FILE"], _ = write(names...)
		if err := runReady(getenv); err == nil {
			t.Errorf("%v: a server with another certificate counts as this one", names)
		}
		srv.Close()
		if err := runReady(getenv); err == nil {
			t.Errorf("%v: a server that is gone counts as ready", names)
		}
	}
}
