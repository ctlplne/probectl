// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func trustedDoHCanary(t *testing.T, srv *httptest.Server) *dnsCanary {
	t.Helper()
	probe, err := NewDNS(Config{Target: "example.org", Timeout: 2 * time.Second, Params: map[string]string{
		"transport": "doh", "server": srv.URL + "/dns-query", "allow_private_targets": "true",
	}})
	if err != nil {
		t.Fatal(err)
	}
	c := probe.(*dnsCanary)
	trusted := srv.Client().Transport.(*http.Transport).TLSClientConfig
	if trusted == nil || trusted.InsecureSkipVerify {
		t.Fatal("test resolver client does not validate its certificate")
	}
	c.dohClient = c.newDoHClient()
	c.dohClient.Transport.(*http.Transport).TLSClientConfig = trusted.Clone()
	return c
}

func TestDNSOverHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Method != http.MethodPost || r.URL.Path != "/dns-query" {
			http.Error(w, "expected HTTPS POST", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		request := new(dns.Msg)
		if err := request.Unpack(body); err != nil {
			http.Error(w, "bad DNS question", http.StatusBadRequest)
			return
		}
		answer := new(dns.Msg)
		answer.SetReply(request)
		answer.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("198.51.100.7"),
		}}
		wire, _ := answer.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	t.Cleanup(srv.Close)

	probe := trustedDoHCanary(t, srv)
	result, err := probe.Run(context.Background())
	if err != nil || !result.Success || result.Attributes["probectl.dns.answer"] != "A 198.51.100.7" {
		t.Fatalf("DoH result success=%v answer=%q error=%q run_error=%v", result.Success, result.Attributes["probectl.dns.answer"], result.Error, err)
	}
}

func TestDoHRejectsUntrustedResolverCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	probe, err := NewDNS(Config{Target: "example.org", Timeout: 2 * time.Second, Params: map[string]string{
		"transport": "doh", "server": srv.URL + "/dns-query", "allow_private_targets": "true",
	}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := probe.Run(context.Background())
	if err != nil || result.Success {
		t.Fatalf("untrusted DoH certificate accepted: success=%v error=%v", result.Success, err)
	}
}

func TestDoHRefusesRedirectToPlaintext(t *testing.T) {
	var plaintextHits atomic.Int32
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plaintextHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(plaintext.Close)
	tlsResolver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plaintext.URL+"/dns-query", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(tlsResolver.Close)
	probe := trustedDoHCanary(t, tlsResolver)
	result, err := probe.Run(context.Background())
	if err != nil || result.Success || plaintextHits.Load() != 0 {
		t.Fatalf("DoH redirect was followed or reported success: success=%v hits=%d error=%v", result.Success, plaintextHits.Load(), err)
	}
}
