// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package siem

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
)

type syslogAdmissionListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *syslogAdmissionListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *syslogAdmissionListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}
func (l *syslogAdmissionListener) Addr() net.Addr { return syslogTestAddr("syslog-test") }

type syslogTestAddr string

func (a syslogTestAddr) Network() string { return "pipe" }
func (a syslogTestAddr) String() string  { return string(a) }

func TestSyslogAdmissionBoundsStalledTLSAndIdleConnections(t *testing.T) {
	ca, err := crypto.GenerateCA("syslog-admission", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, serverKey, err := ca.IssueServerCert("syslog-test", []string{"syslog-test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, clientKey, err := ca.IssueClientCert("edge-fw", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caFile := write("ca.pem", ca.CertPEM())
	serverTLS, err := crypto.ServerClientCertTLSConfig(write("server.pem", serverCert), write("server.key", serverKey), caFile)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := crypto.ClientMTLSConfig(write("client.pem", clientCert), write("client.key", clientKey), caFile)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.ServerName = "syslog-test"
	store := newMemorySyslogStore(10)
	r, err := NewSyslogReceiver(SyslogReceiverConfig{Sources: []SyslogSource{{
		Name: "edge-fw", TenantID: "tenant-a", TLSClientSubject: "CN=edge-fw,O=probectl",
	}}}, store)
	if err != nil {
		t.Fatal(err)
	}
	r.slots = make(chan struct{}, 1)
	r.handshakeTimeout = 150 * time.Millisecond
	r.readTimeout = 150 * time.Millisecond
	ln := &syslogAdmissionListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln) }()
	pipe := func() net.Conn {
		server, client := net.Pipe()
		ln.conns <- tls.Server(server, serverTLS)
		return client
	}
	stalled := pipe()
	defer stalled.Close()
	deadline := time.Now().Add(3 * time.Second)
	for len(r.slots) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(r.slots) != 1 {
		t.Fatal("stalled handshake did not occupy the single bounded slot")
	}
	// Arm the client deadline before admission: the receiver may close an
	// over-capacity net.Pipe as soon as the listener hands it over.
	rejectedServer, rejected := net.Pipe()
	defer rejected.Close()
	if err := rejected.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	ln.conns <- tls.Server(rejectedServer, serverTLS)
	var one [1]byte
	if _, err := rejected.Read(one[:]); err == nil {
		t.Fatal("connection above the cap was accepted")
	}
	for len(r.slots) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(r.slots) != 0 {
		t.Fatal("stalled TLS handshake was not reclaimed by its deadline")
	}
	validRaw := pipe()
	valid := tls.Client(validRaw, clientTLS)
	if err := valid.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(valid, "<34>1 2026-06-30T13:00:00Z edge-1 firewall 731 link_down - uplink down\n"); err != nil {
		t.Fatal(err)
	}
	for len(store.listSyslogEvents("tenant-a")) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(store.listSyslogEvents("tenant-a")); got != 1 {
		t.Fatalf("valid authenticated line after admission recovery: %d events", got)
	}
	for len(r.slots) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(r.slots) != 0 {
		t.Fatal("authenticated idle connection was not reclaimed")
	}
	_ = valid.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
