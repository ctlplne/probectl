// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHTTPCanaryRedactsURLCredentials proves ING-32: a probe URL with userinfo
// authenticates the request (the creds are still sent) but the STORED result
// (Target / url.full) carries only the OTel-semconv REDACTED:REDACTED sentinel,
// never the basic-auth credentials — they must not reach result storage where
// every tenant reader could see them.
func TestHTTPCanaryRedactsURLCredentials(t *testing.T) {
	var gotUser, gotPass string
	var gotAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, gotAuth = r.BasicAuth()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("probeuser", "s3cr3t-probe-password")
	c, err := NewHTTP(Config{
		Target:  u.String(),
		Timeout: 5 * time.Second,
		Params:  map[string]string{AllowPrivateParam: "true"}, // loopback httptest target
	})
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// The probe still authenticated — redaction is display-only, not a drop.
	if !gotAuth || gotUser != "probeuser" || gotPass != "s3cr3t-probe-password" {
		t.Fatalf("probe must still send basic auth, got auth=%v user=%q", gotAuth, gotUser)
	}
	// The stored result must never contain the credential.
	for label, v := range map[string]string{"Target": res.Target, "url.full": res.Attributes["url.full"]} {
		if strings.Contains(v, "s3cr3t-probe-password") || strings.Contains(v, "probeuser") {
			t.Fatalf("stored %s leaks probe credentials: %q", label, v)
		}
		if !strings.Contains(v, "REDACTED:REDACTED") {
			t.Fatalf("stored %s not redacted per OTel semconv: %q", label, v)
		}
	}
}

func TestNewHTTPDefaults(t *testing.T) {
	c, err := NewHTTP(Config{Target: "https://example.com/health"})
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	h := c.(*httpCanary)
	if h.scheme != "https" || h.host != "example.com" || h.port != "443" {
		t.Errorf("got scheme=%s host=%s port=%s", h.scheme, h.host, h.port)
	}
	if h.method != http.MethodGet {
		t.Errorf("method = %q, want GET", h.method)
	}
	if !h.follow {
		t.Errorf("follow=%v, want true", h.follow)
	}
	if h.timeout != 10*time.Second {
		t.Errorf("timeout = %s, want 10s", h.timeout)
	}
	if h.maxBody != defaultMaxBody {
		t.Errorf("maxBody = %d", h.maxBody)
	}
	if !h.statusOK(200) || !h.statusOK(399) || h.statusOK(400) {
		t.Error("default expect should accept 2xx-3xx only")
	}
	if h.Describe().Type != httpType {
		t.Errorf("Describe().Type = %q", h.Describe().Type)
	}
}

func TestHTTPTransportIgnoresAmbientProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:18080")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:18081")

	c, err := NewHTTP(Config{Target: "https://example.com/health"})
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	h := c.(*httpCanary)
	transport := h.transport(nil, &tlsCapture{})
	if transport.Proxy != nil {
		t.Fatal("HTTP canary transport must not honor ambient HTTP_PROXY/HTTPS_PROXY")
	}
}

func TestHTTPCanaryRunBypassesAmbientProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy should not be reached", http.StatusBadGateway)
	}))
	defer proxy.Close()

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	c, err := NewHTTP(Config{
		Target:  target.URL,
		Timeout: time.Second,
		Params:  map[string]string{AllowPrivateParam: "true"},
	})
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Success {
		t.Fatalf("direct probe failed: success=%v err=%q", res.Success, res.Error)
	}
	if got := targetHits.Load(); got != 1 {
		t.Fatalf("target hits = %d, want 1", got)
	}
	if got := proxyHits.Load(); got != 0 {
		t.Fatalf("ambient proxy hits = %d, want 0", got)
	}
}

func TestNewHTTPParams(t *testing.T) {
	c, err := NewHTTP(Config{
		Target:  "http://svc.internal:8080/ping",
		Timeout: 3 * time.Second,
		Params: map[string]string{
			"method":           "post",
			"expect_status":    "200,201",
			"follow_redirects": "false",
			"max_body_bytes":   "2048",
			"ca_file":          "/etc/probectl/ca.pem",
			"body":             "ping",
		},
	})
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	h := c.(*httpCanary)
	if h.scheme != "http" || h.port != "8080" {
		t.Errorf("scheme=%s port=%s", h.scheme, h.port)
	}
	if h.method != "POST" {
		t.Errorf("method = %q, want POST", h.method)
	}
	if h.follow {
		t.Errorf("follow=%v, want false", h.follow)
	}
	if h.maxBody != 2048 || h.caFile != "/etc/probectl/ca.pem" || h.body != "ping" {
		t.Errorf("maxBody=%d caFile=%q body=%q", h.maxBody, h.caFile, h.body)
	}
	if h.timeout != 3*time.Second {
		t.Errorf("timeout = %s", h.timeout)
	}
	if !h.statusOK(200) || !h.statusOK(201) || h.statusOK(204) {
		t.Error("expect_status 200,201 mismatch")
	}
}

// Some sites refuse the name that Go's library gives itself, whatever the page. A web test has one of its own.
func TestAWebTestSaysWhoItIs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "Go-http-client") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, r.UserAgent())
	}))
	defer srv.Close()
	for name, params := range map[string]map[string]string{
		"probectl-synthetic": {},
		"our-monitor/1":      {"user_agent": " our-monitor/1 "},
	} {
		params["allow_private_targets"], params["expect_text"] = "true", name
		c, err := NewHTTP(Config{Target: srv.URL, Params: params})
		if err != nil {
			t.Fatal(err)
		}
		if res, err := c.Run(t.Context()); err != nil || !res.Success {
			t.Errorf("as %s: %v %s", name, err, res.Error)
		}
	}
	for _, wrong := range []string{"a\r\nX-Injected: 1", "caf\u00e9", strings.Repeat("x", 257)} {
		if _, err := NewHTTP(Config{Target: srv.URL, Params: map[string]string{"user_agent": wrong}}); err == nil {
			t.Errorf("%q was taken", wrong)
		}
	}
}

func TestNewHTTPErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{"empty", Config{Target: "  "}},
		{"bad scheme", Config{Target: "ftp://example.com"}},
		{"no host", Config{Target: "http://"}},
		{"bad max_body", Config{Target: "http://x.test", Params: map[string]string{"max_body_bytes": "-5"}}},
		{"bad expect", Config{Target: "http://x.test", Params: map[string]string{"expect_status": "wat"}}},
		{"insecure verification disabled", Config{
			Target:                  "https://x.test",
			Params:                  map[string]string{"insecure_skip_verify": "true"},
			AllowInsecureSkipVerify: true, // A legacy opt-in must not relax the invariant.
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewHTTP(tc.cfg); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseExpectStatus(t *testing.T) {
	ok := []struct {
		in   string
		want []statusRange
	}{
		{"", []statusRange{{200, 399}}},
		{"200", []statusRange{{200, 200}}},
		{"2xx", []statusRange{{200, 299}}},
		{"200-204", []statusRange{{200, 204}}},
		{"200,404,5xx", []statusRange{{200, 200}, {404, 404}, {500, 599}}},
	}
	for _, tc := range ok {
		got, err := parseExpectStatus(tc.in)
		if err != nil {
			t.Errorf("parseExpectStatus(%q): %v", tc.in, err)
			continue
		}
		if len(got) != len(tc.want) {
			t.Errorf("parseExpectStatus(%q) = %v, want %v", tc.in, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("parseExpectStatus(%q)[%d] = %v, want %v", tc.in, i, got[i], tc.want[i])
			}
		}
	}

	for _, bad := range []string{"abc", "099", "600", "6xx", "300-200", "10-20"} {
		if _, err := parseExpectStatus(bad); err == nil {
			t.Errorf("parseExpectStatus(%q) should error", bad)
		}
	}
}

func TestStatusOK(t *testing.T) {
	c := &httpCanary{expect: mustExpect(t, "5xx")}
	if !c.statusOK(503) || c.statusOK(200) {
		t.Error("5xx matcher wrong")
	}
}

func TestDescribeExpect(t *testing.T) {
	got := describeExpect([]statusRange{{200, 200}, {500, 599}})
	if got != "200,500-599" {
		t.Errorf("describeExpect = %q", got)
	}
}

func TestTLSVersionName(t *testing.T) {
	for v, want := range map[uint16]string{
		0x0304: "1.3",
		0x0303: "1.2",
		0x0302: "1.1",
		0x0301: "1.0",
	} {
		if got := tlsVersionName(v); got != want {
			t.Errorf("tlsVersionName(%#x) = %q, want %q", v, got, want)
		}
	}
	if got := tlsVersionName(0x0300); got != "0x0300" {
		t.Errorf("unknown version = %q", got)
	}
}

func TestChainSummary(t *testing.T) {
	chain := []*x509.Certificate{
		{Subject: pkix.Name{CommonName: "leaf.example"}},
		{Subject: pkix.Name{CommonName: "Intermediate CA"}},
		{Subject: pkix.Name{CommonName: "Root CA"}},
	}
	if got := chainSummary(chain); got != "leaf.example > Intermediate CA > Root CA" {
		t.Errorf("chainSummary = %q", got)
	}
}

func TestAttachPeer(t *testing.T) {
	res := &Result{Attributes: map[string]string{}}
	attachPeer(res, "203.0.113.9:443")
	if res.Attributes["network.peer.address"] != "203.0.113.9" || res.Attributes["network.peer.port"] != "443" {
		t.Errorf("peer attrs = %v", res.Attributes)
	}

	res2 := &Result{Attributes: map[string]string{}}
	attachPeer(res2, "")
	if len(res2.Attributes) != 0 {
		t.Errorf("empty peer should add nothing, got %v", res2.Attributes)
	}
}

func TestMsf(t *testing.T) {
	if msf(time.Second) != 1000 {
		t.Errorf("msf(1s) = %v, want 1000", msf(time.Second))
	}
}

func mustExpect(t *testing.T, s string) []statusRange {
	t.Helper()
	r, err := parseExpectStatus(s)
	if err != nil {
		t.Fatalf("parseExpectStatus(%q): %v", s, err)
	}
	return r
}
