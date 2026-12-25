// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSplitTarget(t *testing.T) {
	cases := []struct {
		target, port       string
		wantHost, wantPort string
		wantErr            bool
	}{
		{"example.com:443", "", "example.com", "443", false},
		{"example.com", "8080", "example.com", "8080", false},
		{"10.0.0.1:53", "", "10.0.0.1", "53", false},
		{"[::1]:80", "", "::1", "80", false},
		{"example.com", "", "", "", true}, // no port anywhere
		{"", "", "", "", true},            // empty target
		{"host", "99999", "", "", true},   // out-of-range port
	}
	for _, c := range cases {
		h, p, err := splitTarget(c.target, c.port)
		if c.wantErr {
			if err == nil {
				t.Errorf("splitTarget(%q,%q): want error", c.target, c.port)
			}
			continue
		}
		if err != nil || h != c.wantHost || p != c.wantPort {
			t.Errorf("splitTarget(%q,%q) = %q,%q,%v; want %q,%q", c.target, c.port, h, p, err, c.wantHost, c.wantPort)
		}
	}
}

func TestNewTCPParams(t *testing.T) {
	if _, err := NewTCP(Config{Type: "tcp"}); err == nil {
		t.Error("missing target should error")
	}
	if _, err := NewTCP(Config{Type: "tcp", Target: "h"}); err == nil {
		t.Error("target without a port should error")
	}
	got, err := NewTCP(Config{Type: "tcp", Target: "h:80"})
	if err != nil {
		t.Fatal(err)
	}
	if c := got.(*tcpCanary); c.count != 3 || c.host != "h" || c.port != "80" {
		t.Errorf("tcp defaults wrong: %+v", c)
	}
	if _, err := NewTCP(Config{Type: "tcp", Target: "h:80", Params: map[string]string{"dscp": "64"}}); err == nil {
		t.Error("dscp 64 (out of range) should error")
	}
}

func TestNewUDPParams(t *testing.T) {
	got, err := NewUDP(Config{Type: "udp", Target: "h", Params: map[string]string{"port": "9", "count": "7", "payload_bytes": "20"}})
	if err != nil {
		t.Fatal(err)
	}
	if c := got.(*udpCanary); c.count != 7 || c.payload != 20 || c.port != "9" {
		t.Errorf("udp params wrong: %+v", c)
	}
	if _, err := NewUDP(Config{Type: "udp", Target: "h:9", Params: map[string]string{"payload_bytes": "4"}}); err == nil {
		t.Error("payload_bytes below the header size should error")
	}
}

func TestUDPDialFailureReturnsFailedResult(t *testing.T) {
	// DPR-204: the target used to be "127.0.0.1:0", and that is a dial failure
	// on darwin ("can't assign requested address") and NOT one on Linux, where
	// connect() to port 0 succeeds and the probe goes on to send its datagrams.
	// So on CI this test was not exercising a dial failure at all — it was
	// asserting a "no echoes" error contained the word "dial", and failing. A
	// name from RFC 6761's reserved `.invalid` TLD cannot resolve on any
	// platform, so the failure is the product's own dial path on every host.
	const target = "no-such-host.invalid:9"
	c, err := NewUDP(Config{
		Type: "udp", Target: target, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("dial failure returned plugin error: %v", err)
	}
	if res.Success || res.Error == "" || !strings.Contains(res.Error, "dial") {
		t.Fatalf("dial failure result = %+v", res)
	}
	if res.Duration <= 0 || res.Type != udpType || res.Target != target {
		t.Fatalf("dial failure metadata = %+v", res)
	}
}

// A failed TCP test that does not say why sends people to look at a server that may be fine: the port can be closed,
// the name unknown, or the test may not be allowed to go there, in which case nothing was sent at all.
func TestAFailedTCPTestSaysWhy(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	for _, tc := range []struct {
		name, target string
		params       map[string]string
		want         string
	}{
		{"nothing listens", fmt.Sprintf("127.0.0.1:%d", port), map[string]string{AllowPrivateParam: "true"}, "connection refused"},
		{"it may not go there", fmt.Sprintf("localhost:%d", port), nil, "this test may not ask those"},
		{"no such name", "no-such-host.invalid:443", nil, "lookup no-such-host.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewTCP(Config{Type: "tcp", Target: tc.target, Params: tc.params, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.Run(context.Background())
			if err != nil || res.Success || !strings.Contains(res.Error, "TCP connects to "+tc.target+" failed: ") || !strings.Contains(res.Error, tc.want) {
				t.Fatalf("want the cause %q, got %q (%v)", tc.want, res.Error, err)
			}
		})
	}
}
