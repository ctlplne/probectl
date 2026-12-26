// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"

	"github.com/ctlplne/probectl/internal/agenttransport"
	"github.com/ctlplne/probectl/internal/crypto"
)

// Somebody starts with the certificate that the server made for itself, and later gives it the one of their
// company. The agents know nothing but the old authority, and every one of them was locked out for good
// (DPR-1351). They ask for the certificate that the authority of their own identity has signed.
func TestAgentsOutliveANewCertificateOfTheServer(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	writeFile := func(folder, name string, content []byte) string {
		t.Helper()
		path := filepath.Join(folder, name)
		must(os.WriteFile(path, content, 0o600))
		return path
	}
	authority := func(name string) *crypto.CA {
		t.Helper()
		ca, err := crypto.GenerateCA(name, time.Hour)
		must(err)
		return ca
	}
	before, company, stranger := authority("the server's own"), authority("company"), authority("somebody else")
	root, err := crypto.GenerateRootCA(crypto.AgentRootName, time.Hour)
	must(err)
	issuing, err := root.IssueIntermediate("agents, issuing", time.Hour)
	must(err)

	dir := t.TempDir()
	webCert, webKey, err := company.IssueServerCert("server", []string{"127.0.0.1"}, time.Hour)
	must(err)
	agentCA := append(root.CertPEM(), issuing.CertPEM()...)
	certFile, keyFile, caFile := writeFile(dir, "tls.crt", webCert), writeFile(dir, "tls.key", webKey), writeFile(dir, "agent-ca.crt", agentCA)

	// An agent's folder: its identity, the authority that issued it, and whom it trusts as its server.
	identity := func(serverCA, ownCA []byte) (cert, key, trust string) {
		t.Helper()
		folder := t.TempDir()
		certPEM, keyPEM, err := issuing.IssueClientCert("agent-1", crypto.AgentSPIFFEID("t1", "agent-1"), time.Hour)
		must(err)
		if ownCA != nil {
			writeFile(folder, IdentityCAFile, ownCA)
		}
		return writeFile(folder, IdentityCertFile, append(certPEM, issuing.CertPEM()...)), writeFile(folder, IdentityKeyFile, keyPEM), writeFile(folder, IdentityServerCAFile, serverCA)
	}
	for _, tc := range []struct {
		name            string
		serverCA, ownCA []byte
		door            func() (*tls.Certificate, error)
		connects        bool
	}{
		{"it knows the authority of the web certificate", company.CertPEM(), agentCA, nil, true},
		{"it knows only the one from before", before.CertPEM(), agentCA, issuing.AgentDoorCertificate, true},
		{"the server has no other certificate, as before v0.7.15", before.CertPEM(), agentCA, nil, false},
		{"the server cannot issue one now", before.CertPEM(), agentCA, func() (*tls.Certificate, error) { return nil, errors.New("sealed") }, false},
		{"somebody else pretends to be the server", before.CertPEM(), agentCA, stranger.AgentDoorCertificate, false},
		{"the agent does not know who issued its identity", before.CertPEM(), nil, issuing.AgentDoorCertificate, false},
		{"an authority from outside issued its identity", before.CertPEM(), stranger.CertPEM(), stranger.AgentDoorCertificate, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv, err := agenttransport.New(certFile, keyFile, caFile, nil, nil, nil, slog.New(slog.DiscardHandler))
			must(err)
			srv.WithAgentDoor(tc.door)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			must(err)
			ctx, stop := context.WithCancel(t.Context())
			ended := make(chan struct{})
			go func() { defer close(ended); _ = srv.ServeListener(ctx, listener) }()
			defer func() { stop(); <-ended }()

			cert, key, trust := identity(tc.serverCA, tc.ownCA)
			// An agent makes a new client for each session, and a session ends with its first refused handshake.
			session := func() bool {
				client, err := Dial(listener.Addr().String(), cert, key, trust, "")
				must(err)
				defer func() { _ = client.Close() }()
				wait, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				client.conn.Connect()
				for {
					switch state := client.conn.GetState(); {
					case state == connectivity.Ready: // the server says its first word when both sides trust each other
						return true
					case state == connectivity.TransientFailure || !client.conn.WaitForStateChange(wait, state):
						return false
					}
				}
			}
			connected := false
			for range 3 {
				connected = connected || session()
			}
			if connected != tc.connects {
				t.Fatalf("connected = %t, want %t", connected, tc.connects)
			}
		})
	}
}

// The identity of an agent is renewed each day over the address that browsers use, by the same two certificates.
func TestAnIdentityIsRenewedUnderANewCertificateOfTheServer(t *testing.T) {
	company, err := crypto.GenerateCA("company", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	webCert, webKey, err := company.IssueServerCert("server", []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	web, err := tls.X509KeyPair(webCert, webKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := crypto.GenerateRootCA(crypto.AgentRootName, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := root.IssueIntermediate("probectl agent issuing", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	agentCA := append(root.CertPEM(), issuing.CertPEM()...)
	const tenant, agentID = "11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333"
	id := crypto.AgentSPIFFEID(tenant, agentID)
	for name, source := range map[string]func() (*tls.Certificate, error){"with": issuing.AgentDoorCertificate, "without": func() (*tls.Certificate, error) { return nil, errors.New("sealed") }} {
		var asked int
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked++
			cert, _, err := issuing.SignCSR([]byte(csrOf(r)), id, time.Hour)
			if err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"cert_pem": string(cert), "ca_bundle": string(agentCA), "spiffe_id": id,
				"tenant_id": tenant, "agent_id": agentID, "serial": "ab12", "not_after": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{web}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &web, nil }}
		crypto.AddAgentDoor(srv.TLS, source)
		srv.StartTLS()

		dir := filepath.Join(t.TempDir(), "identity")
		certPEM, keyPEM, err := issuing.IssueClientCert(agentID, id, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeIdentityDir(dir, append(certPEM, issuing.CertPEM()...), keyPEM, agentCA); err != nil {
			t.Fatal(err)
		}
		trust := filepath.Join(dir, IdentityServerCAFile)
		if err := writeOwnerOnly(trust, root.CertPEM()); err != nil { // not the company's
			t.Fatal(err)
		}
		_, err = Rotate(t.Context(), srv.URL, filepath.Join(dir, IdentityCertFile), filepath.Join(dir, IdentityKeyFile), trust)
		srv.Close()
		if renewed := err == nil && asked == 1; renewed != (name == "with") {
			t.Errorf("%s the agents' own certificate: renewed = %t after %d requests: %v", name, renewed, asked, err)
		}
		if name == "without" && !crypto.ServerNotTrusted(err) {
			t.Errorf("the reason that an operator needs is lost: %v", err)
		}
	}
}

// Something on the way that only lets known names through ends the second handshake, and says nothing about a
// certificate. The agent stayed on it until it was restarted, although the usual one was well again.
func TestTheUsualCertificateGetsItsTurnAgain(t *testing.T) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	second := &atomic.Bool{}
	second.Store(true)
	doors := eitherDoor{credentials.NewTLS(config), credentials.NewTLS(config), second}
	here, there := net.Pipe()
	_ = there.Close()
	if _, _, err := doors.ClientHandshake(t.Context(), "control.example", here); err == nil || second.Load() {
		t.Fatalf("after a second handshake that was cut off (%v), the agent asks for the second certificate again: %t", err, second.Load())
	}
}
