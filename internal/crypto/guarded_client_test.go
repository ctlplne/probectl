// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// GuardedHTTPClient must refuse a connection whose resolved address is in a
// reserved range (loopback/link-local/metadata/private) BEFORE the socket is
// opened — the SSRF guard that protects tenant-controlled egress (webhooks).
func TestGuardedHTTPClientBlocksReservedDestinationsPreConnect(t *testing.T) {
	// A real loopback listener: if the guard worked, it never accepts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Bool
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted.Store(true)
			c.Close()
		}
	}()

	c := GuardedHTTPClient(3 * time.Second)
	for _, url := range []string{
		"https://" + ln.Addr().String(), // loopback (real listener)
		"https://169.254.169.254/",      // cloud metadata (link-local)
		"https://10.0.0.1/",             // RFC1918
		"https://[::1]/",                // IPv6 loopback
		"http://127.0.0.1:1/",           // this-network / loopback
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("request to %s was not blocked", url)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if accepted.Load() {
		t.Fatal("the guarded dialer opened a socket to the loopback listener")
	}
}

// A configured private egress proxy cannot safely resolve a tenant hostname:
// its DNS view may point to private or metadata space despite our own answer.
func TestGuardedHTTPClientRefusesHostnameThroughEgressProxy(t *testing.T) {
	proxy, tunnels := connectProxy(t, "127.0.0.1:1")
	c := guardedHTTPClient(3*time.Second, hardenedTLS(), envProxyAddrs(&httpproxy.Config{HTTPSProxy: proxy}), nil)
	c.Transport.(*http.Transport).Proxy = guardedProxy(http.ProxyURL(&url.URL{Scheme: "http", Host: proxy}))
	resp, err := c.Post("https://example.com/hook", "application/json", strings.NewReader("{}"))
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil || tunnels.Load() != 0 {
		t.Fatalf("tenant hostname reached proxy: err=%v tunnels=%d", err, tunnels.Load())
	}
}

func TestEnvProxyAddrsCanonicalizesLikeTheTransport(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  httpproxy.Config
		want []string
	}{
		{"none", httpproxy.Config{}, nil},
		{"bare host:port", httpproxy.Config{HTTPSProxy: "127.0.0.1:3128"}, []string{"127.0.0.1:3128"}},
		{"http default port", httpproxy.Config{HTTPProxy: "http://proxy.corp"}, []string{"proxy.corp:80"}},
		{"https explicit port", httpproxy.Config{HTTPSProxy: "https://proxy.corp:8443"}, []string{"proxy.corp:8443"}},
		{"socks5 ipv6", httpproxy.Config{HTTPSProxy: "socks5://[::1]"}, []string{"[::1]:1080"}},
		{"both", httpproxy.Config{HTTPProxy: "10.0.0.5:3128", HTTPSProxy: "10.0.0.6:3129"}, []string{"10.0.0.5:3128", "10.0.0.6:3129"}},
		{"unknown scheme without port adds nothing", httpproxy.Config{HTTPSProxy: "gopher://proxy.corp"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := envProxyAddrs(&tc.cfg)
			if len(got) != len(tc.want) {
				t.Fatalf("envProxyAddrs = %v, want %v", got, tc.want)
			}
			for _, w := range tc.want {
				if !got[w] {
					t.Fatalf("envProxyAddrs = %v, missing %s", got, w)
				}
			}
		})
	}
}

// connectProxy is a loopback HTTP CONNECT proxy that tunnels every request to
// upstream, counting the tunnels it opened.
func connectProxy(t *testing.T, upstream string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var tunnels atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.Dial("tcp", upstream)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				tunnels.Add(1)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(up, conn) }()
				_, _ = io.Copy(conn, up)
			}()
		}
	}()
	return ln.Addr().String(), &tunnels
}

// Through a proxy the dial-time guard sees only the proxy's address. A
// destination must be a public literal IP; hostnames can resolve differently
// at the proxy, so even a public local DNS answer is insufficient.
func TestGuardedProxyRefusesReservedDestinations(t *testing.T) {
	proxy, tunnels := connectProxy(t, "127.0.0.1:1")
	c := guardedHTTPClient(3*time.Second, hardenedTLS(), envProxyAddrs(&httpproxy.Config{HTTPSProxy: proxy}), nil)
	c.Transport.(*http.Transport).Proxy = guardedProxy(http.ProxyURL(&url.URL{Scheme: "http", Host: proxy}))

	for _, dest := range []string{
		"https://127.0.0.1:8443/hook",
		"https://[::1]/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://internal.corp.test/hook",
		"https://rebind.example.test/hook",
		"https://example.com/hook",
		"https://only-the-proxy-resolves.example.com/hook",
	} {
		resp, err := c.Post(dest, "application/json", strings.NewReader("{}"))
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("proxied request to %s was sent; want it refused before the proxy", dest)
		}
	}
	if n := tunnels.Load(); n != 0 {
		t.Fatalf("the proxy opened %d tunnels for unsafe destinations", n)
	}
}

func TestGuardedProxyRefusesUnresolvedNames(t *testing.T) {
	proxyURL := &url.URL{Scheme: "http", Host: "proxy.example:3128"}
	for _, host := range []string{"tenant.example", "only-proxy-resolves.example", "example.com"} {
		t.Run(host, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://"+host+"/hook", nil)
			got, err := guardedProxy(http.ProxyURL(proxyURL))(req)
			if err == nil || got != nil {
				t.Fatalf("tenant hostname delegated to proxy: proxy=%v err=%v", got, err)
			}
		})
	}
}

// Local public DNS cannot prove what a proxy's independent resolver will
// connect to. A proxy may map this same name to RFC1918 or metadata space.
func TestGuardedProxyRejectsSplitHorizonPublicName(t *testing.T) {
	proxyURL := &url.URL{Scheme: "http", Host: "proxy.example:3128"}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/hook", nil)
	got, err := guardedProxy(http.ProxyURL(proxyURL))(req)
	if err == nil || got != nil {
		t.Fatalf("public local DNS delegated tenant host to independently resolving proxy: proxy=%v err=%v", got, err)
	}
}

func TestGuardedProxyAllowsOnlyPublicIPLiteral(t *testing.T) {
	proxyURL := &url.URL{Scheme: "http", Host: "proxy.example:3128"}
	req := httptest.NewRequest(http.MethodGet, "https://93.184.215.14/hook", nil)
	got, err := guardedProxy(http.ProxyURL(proxyURL))(req)
	if err != nil || got == nil || got.String() != proxyURL.String() {
		t.Fatalf("public literal rejected: proxy=%v err=%v", got, err)
	}
}
