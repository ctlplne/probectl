// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// The time of the lookup and the time of the whole test run out together, and either of them may be first. The same
// silent name server was "no name server gave an address" to one test and "no answer in time" to the next (DPR-1402).
func TestAPageWhoseNameGetsNoAnswerSaysSo(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	usual := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = usual })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", silent.LocalAddr().String())
	}}
	page, err := NewHTTP(Config{Type: httpType, Target: "https://shop.corp.test/checkout", Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for range 200 {
		res, err := page.Run(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if res.Success || !strings.Contains(res.Error, "lookup shop.corp.test: i/o timeout") {
			t.Fatalf("a page whose name got no answer says %q", res.Error)
		}
	}
}

// A server that is found and does not answer is no matter of names.
func TestASilentServerIsNoMatterOfNames(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	_, port, _ := net.SplitHostPort(server.Addr().String())
	page, err := NewHTTP(Config{Type: httpType, Target: "http://localhost:" + port, Timeout: 150 * time.Millisecond,
		Params: map[string]string{"allow_private_targets": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := page.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Success || strings.Contains(res.Error, "lookup") {
		t.Errorf("a server that does not answer says %q", res.Error)
	}
}
