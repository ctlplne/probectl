// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// names is a network whose name server can fall silent.
type names struct {
	server string // where mail.corp.test really is
	fails  error  // what a lookup ends with
	hangs  bool   // a lookup ends when the time does
	dialed []string
}

func (n *names) dial(ctx context.Context, network, address string) (net.Conn, error) {
	n.dialed = append(n.dialed, address)
	if strings.HasPrefix(address, "mail.corp.test:") {
		if n.hangs {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if n.fails != nil {
			return nil, n.fails
		}
		address = n.server
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func TestAReceiverIsFoundWhileNoNameServerAnswers(t *testing.T) {
	patience := lookupPatience
	lookupPatience = 50 * time.Millisecond
	t.Cleanup(func() { lookupPatience = patience })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	const mail = "mail.corp.test:587"
	silent := &net.OpError{Op: "dial", Err: &net.DNSError{Err: "i/o timeout", Name: "mail.corp.test", IsTimeout: true}}
	gone := &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "mail.corp.test", IsNotFound: true}}
	n, known := &names{server: listener.Addr().String()}, &lastKnown{}
	reach := func() error {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		n.dialed = nil
		conn, err := known.dial(ctx, n.dial, "tcp", mail)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}

	n.fails = silent
	if err := reach(); err == nil || len(n.dialed) != 1 {
		t.Fatalf("a receiver nobody ever reached was reached at %q (%v)", n.dialed, err)
	}
	n.fails = nil
	if err := reach(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(){
		"the name server says nothing": func() { n.fails = silent },
		"the lookup hangs":             func() { n.fails, n.hangs = nil, true },
	} {
		change()
		if err := reach(); err != nil || !slices.Equal(n.dialed, []string{mail, n.server}) {
			t.Errorf("%s: %v, tried %q", name, err, n.dialed)
		}
		n.fails, n.hangs = nil, false
	}
	// A name that is gone is an answer, and so is a machine that refuses.
	n.fails = gone
	if err := reach(); !errors.Is(err, gone) || len(n.dialed) != 1 {
		t.Errorf("a name that does not exist any more was reached at %q (%v)", n.dialed, err)
	}
	n.fails = &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	if err := reach(); err == nil || len(n.dialed) != 1 {
		t.Errorf("a refused connection was tried again at %q (%v)", n.dialed, err)
	}
	// Old knowledge is none.
	n.fails = silent
	known.put(mail, n.server, time.Now().Add(-lastKnownFor-time.Hour))
	if err := reach(); err == nil {
		t.Error("an address from last week was used")
	}
}

// The certificate has to name the receiver at the remembered address, too.
func TestARememberedAddressStillNeedsTheCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler()) // its certificate names example.com
	defer server.Close()
	silent := &net.OpError{Op: "dial", Err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}
	client := server.Client()
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if !strings.HasPrefix(address, "127.0.0.1:") {
			return nil, silent
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	RememberReceivers(client)
	for host, want := range map[string]bool{"example.com": true, "mail.corp.test": false} {
		receivers.put(host+":443", server.Listener.Addr().String(), time.Now())
		resp, err := client.Get("https://" + host + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != want {
			t.Errorf("%s at the remembered address: %v", host, err)
		}
	}
}

// The guard against reserved addresses looks at a remembered one as at any other.
func TestARememberedAddressStillMeetsTheGuard(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	usual, patience := net.DefaultResolver, lookupPatience
	t.Cleanup(func() { net.DefaultResolver, lookupPatience = usual, patience })
	lookupPatience = 50 * time.Millisecond
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", silent.LocalAddr().String())
	}}
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	receivers.put("hook.corp.test:443", server.Listener.Addr().String(), time.Now())
	resp, err := RememberReceivers(GuardedHTTPClient(2 * time.Second)).Get("https://hook.corp.test/")
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "reserved address") {
		t.Errorf("the guard let a remembered address of this computer through: %v", err)
	}
}
