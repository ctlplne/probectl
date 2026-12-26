// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package threat

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/crypto"
	selfmetrics "github.com/ctlplne/probectl/internal/metrics"
)

func cert(t *testing.T, o crypto.TestCertOptions) *x509.Certificate {
	t.Helper()
	c, _, err := crypto.GenerateTestCert(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func hasKind(findings []Finding, k FindingKind) bool {
	for _, f := range findings {
		if f.Kind == k {
			return true
		}
	}
	return false
}

func TestAnalyzeExpiredExpiringHealthy(t *testing.T) {
	a := NewAnalyzer(Config{ExpiryWarning: 21 * 24 * time.Hour, TrustctlURL: "https://trustctl.example"}, nil)
	now := time.Now()

	expired := cert(t, crypto.TestCertOptions{CommonName: "old.example", DNSNames: []string{"old.example"}, NotAfter: now.Add(-time.Hour)})
	p := a.Analyze(context.Background(), TLSObservation{Target: "old.example", TLSVersion: "1.3", Cipher: "TLS_AES_128_GCM_SHA256", Leaf: expired, ObservedAt: now})
	if !hasKind(p.Findings, FindingExpired) || p.Severity != SeverityCritical {
		t.Errorf("expired cert should be a critical finding, got %+v", p)
	}
	if p.Handoff == nil || p.Handoff.URL == "" || !strings.Contains(p.Handoff.URL, "old.example") {
		t.Errorf("expired cert should offer a trustctl handoff to the domain, got %+v", p.Handoff)
	}

	exp := cert(t, crypto.TestCertOptions{CommonName: "soon.example", DNSNames: []string{"soon.example"}, NotAfter: now.Add(10 * 24 * time.Hour)})
	if p := a.Analyze(context.Background(), TLSObservation{Target: "soon.example", TLSVersion: "1.3", Leaf: exp, ObservedAt: now}); !hasKind(p.Findings, FindingExpiringSoon) {
		t.Errorf("cert within the expiry window should be expiring_soon, got %+v", p.Findings)
	}

	good := cert(t, crypto.TestCertOptions{CommonName: "good.example", DNSNames: []string{"good.example"}, NotAfter: now.Add(365 * 24 * time.Hour)})
	p = a.Analyze(context.Background(), TLSObservation{Target: "good.example", TLSVersion: "1.3", Cipher: "TLS_AES_256_GCM_SHA384", Leaf: good, ObservedAt: now})
	if len(p.Findings) != 0 || p.Handoff != nil {
		t.Errorf("a healthy cert should have no findings or handoff, got %+v", p)
	}
}

func TestAnalyzeSelfSignedWeakKeyProtocolCipher(t *testing.T) {
	a := NewAnalyzer(Config{}, nil)
	now := time.Now()

	ss := cert(t, crypto.TestCertOptions{CommonName: "self.example", DNSNames: []string{"self.example"}, SelfSigned: true})
	p := a.Analyze(context.Background(), TLSObservation{Target: "self.example", TLSVersion: "1.0", Cipher: "TLS_RSA_WITH_RC4_128_SHA", Leaf: ss, ObservedAt: now})
	for _, want := range []FindingKind{FindingSelfSigned, FindingDeprecatedTLS, FindingWeakCipher} {
		if !hasKind(p.Findings, want) {
			t.Errorf("expected %s, got %+v", want, p.Findings)
		}
	}

	weak := cert(t, crypto.TestCertOptions{CommonName: "weak.example", DNSNames: []string{"weak.example"}, RSABits: 1024})
	if p := a.Analyze(context.Background(), TLSObservation{Target: "weak.example", TLSVersion: "1.2", Leaf: weak, ObservedAt: now}); !hasKind(p.Findings, FindingWeakKey) {
		t.Errorf("a 1024-bit RSA key should be weak_key, got %+v", p.Findings)
	}
}

func TestAnalyzeUntrustedChain(t *testing.T) {
	no := false
	p := NewAnalyzer(Config{}, nil).Analyze(context.Background(),
		TLSObservation{Target: "x", TLSVersion: "1.2", Verified: &no, ObservedAt: time.Now()})
	if !hasKind(p.Findings, FindingUntrustedChain) || p.Severity != SeverityCritical {
		t.Errorf("an unverified chain should be a critical finding, got %+v", p)
	}
}

type fakeCT struct {
	finding Finding
	ok      bool
}

func (f fakeCT) Check(context.Context, *x509.Certificate) (Finding, bool) { return f.finding, f.ok }

func TestAnalyzeCTCorrelation(t *testing.T) {
	a := NewAnalyzer(Config{}, fakeCT{finding: Finding{Kind: FindingCTNotLogged, Severity: SeverityInfo, Message: "not in CT"}, ok: true})
	c := cert(t, crypto.TestCertOptions{CommonName: "ct.example", DNSNames: []string{"ct.example"}})
	if p := a.Analyze(context.Background(), TLSObservation{Target: "ct.example", TLSVersion: "1.3", Leaf: c, ObservedAt: time.Now()}); !hasKind(p.Findings, FindingCTNotLogged) {
		t.Errorf("the CT checker's anomaly should appear in findings, got %+v", p.Findings)
	}
}

func TestCrtShGraceful(t *testing.T) {
	leaf := cert(t, crypto.TestCertOptions{CommonName: "crtsh.example"})

	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) }))
	defer empty.Close()
	if f, ok := (&CrtSh{endpoint: empty.URL, client: empty.Client()}).Check(context.Background(), leaf); !ok || f.Kind != FindingCTNotLogged {
		t.Errorf("a serial absent from CT should be ct_not_logged, got %v/%v", f, ok)
	}

	logged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[{"id":1}]`)) }))
	defer logged.Close()
	if _, ok := (&CrtSh{endpoint: logged.URL, client: logged.Client()}).Check(context.Background(), leaf); ok {
		t.Error("a logged cert should yield no finding")
	}

	// A down / unreachable CT source degrades gracefully (no finding, no error).
	if _, ok := NewCrtSh("https://127.0.0.1:1", time.Second).Check(context.Background(), leaf); ok {
		t.Error("an unreachable CT source must degrade gracefully")
	}
}

func TestCrtShBoundsResponseBody(t *testing.T) {
	// A response of exactly the cap is accepted; one byte more must degrade
	// closed BEFORE JSON decoding. The old way — io.LimitReader truncating the
	// body to the cap — let an oversized upstream body decode as a complete,
	// trusted CT answer from a silent prefix.
	pad := func(total int) []byte {
		body := make([]byte, total)
		copy(body, "[]")
		for i := 2; i < total; i++ {
			body[i] = ' '
		}
		return body
	}

	exact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(pad(int(maxCrtShResponseBodyBytes)))
	}))
	defer exact.Close()
	atLimit := &CrtSh{endpoint: exact.URL, client: exact.Client()}
	if f, ok := atLimit.Check(context.Background(), cert(t, crypto.TestCertOptions{CommonName: "ct-exact.example"})); !ok || f.Kind != FindingCTNotLogged {
		t.Fatalf("a valid body of exactly the cap must be accepted, got %v/%v", f, ok)
	}
	if stats := atLimit.statsSnapshot(); stats.Degraded != 0 {
		t.Fatalf("exact-limit body must not degrade, stats = %+v", stats)
	}

	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(pad(int(maxCrtShResponseBodyBytes) + 1))
	}))
	defer oversized.Close()
	overLimit := &CrtSh{endpoint: oversized.URL, client: oversized.Client()}
	if f, ok := overLimit.Check(context.Background(), cert(t, crypto.TestCertOptions{CommonName: "ct-over.example"})); ok {
		t.Fatalf("cap+1 body must degrade to no finding, got %v/%v", f, ok)
	}
	if stats := overLimit.statsSnapshot(); stats.Degraded != 1 {
		t.Fatalf("cap+1 body must be recorded as degraded, not accepted from a truncated prefix, stats = %+v", stats)
	}
}

func TestCrtShCachesSerial(t *testing.T) {
	leaf := cert(t, crypto.TestCertOptions{CommonName: "cached.example"})
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()

	reg := selfmetrics.New("test", "ct")
	checker := (&CrtSh{endpoint: srv.URL, client: srv.Client()}).WithMetrics(reg)
	for i := 0; i < 2; i++ {
		f, ok := checker.Check(context.Background(), leaf)
		if !ok || f.Kind != FindingCTNotLogged || f.Severity != SeverityInfo {
			t.Fatalf("check %d = %v/%v, want info ct_not_logged", i, f, ok)
		}
	}
	if calls != 1 {
		t.Fatalf("crt.sh calls = %d, want 1 cached serial/fingerprint lookup", calls)
	}
	stats := checker.statsSnapshot()
	if stats.CacheMisses != 1 || stats.CacheHits != 1 || stats.Requests != 1 {
		t.Fatalf("stats = %+v, want one miss, one hit, one request", stats)
	}
	if got := reg.Counter("probectl_ct_cache_hits_total", "").Value(); got != 1 {
		t.Fatalf("cache hit metric = %d, want 1", got)
	}
}

func TestCrtShBackoffAfterRateLimit(t *testing.T) {
	leaf1 := cert(t, crypto.TestCertOptions{CommonName: "first.example"})
	leaf2 := cert(t, crypto.TestCertOptions{CommonName: "second.example"})
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer srv.Close()

	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	checker := &CrtSh{
		endpoint:    srv.URL,
		client:      srv.Client(),
		now:         func() time.Time { return now },
		baseBackoff: time.Second,
		maxBackoff:  time.Minute,
	}

	if _, ok := checker.Check(context.Background(), leaf1); ok {
		t.Fatal("429 response must degrade to no CT finding")
	}
	if calls != 1 {
		t.Fatalf("calls after first miss = %d, want 1", calls)
	}

	if _, ok := checker.Check(context.Background(), leaf2); ok {
		t.Fatal("open CT circuit must degrade to no finding")
	}
	if calls != 1 {
		t.Fatalf("calls during backoff = %d, want still 1", calls)
	}
	if stats := checker.statsSnapshot(); stats.Degraded != 1 || stats.SkippedBackoff != 1 {
		t.Fatalf("stats during backoff = %+v, want degraded=1 skipped_backoff=1", stats)
	}

	now = now.Add(2 * time.Second)
	if _, ok := checker.Check(context.Background(), leaf2); ok {
		t.Fatal("second 429 after backoff must still degrade to no finding")
	}
	if calls != 2 {
		t.Fatalf("calls after backoff = %d, want 2", calls)
	}
}

func TestCrtShRejectsPlaintextRemote(t *testing.T) {
	leaf := cert(t, crypto.TestCertOptions{CommonName: "crtsh.example"})
	if _, ok := NewCrtSh("http://crt.example", time.Second).Check(context.Background(), leaf); ok {
		t.Fatal("remote plaintext CT endpoint must fail closed without a lookup")
	}

	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[]"))
	}))
	defer loopback.Close()
	if f, ok := NewCrtSh(loopback.URL, time.Second).Check(context.Background(), leaf); !ok || f.Kind != FindingCTNotLogged {
		t.Fatalf("loopback plaintext CT fixture should be allowed, got %v/%v", f, ok)
	}
}

func TestFromCanaryAttributes(t *testing.T) {
	now := time.Now()
	c := cert(t, crypto.TestCertOptions{CommonName: "obs.example", DNSNames: []string{"obs.example"}})
	attrs := map[string]string{
		"tls.protocol.version":         "1.2",
		"tls.cipher.suite":             "TLS_AES_128_GCM_SHA256", // renamed from tls.cipher (ARCH-001)
		"probectl.tls.server.verified": "true",
		"probectl.tls.server.cert":     base64.StdEncoding.EncodeToString(c.Raw),
	}
	obs, ok := FromCanaryAttributes("obs.example", attrs, now)
	if !ok || obs.TLSVersion != "1.2" || obs.Leaf == nil || obs.Verified == nil || !*obs.Verified {
		t.Fatalf("observation = %+v ok=%v", obs, ok)
	}
	if obs.Leaf.Subject.CommonName != "obs.example" {
		t.Errorf("leaf CN = %s", obs.Leaf.Subject.CommonName)
	}
	if _, ok := FromCanaryAttributes("x", map[string]string{}, now); ok {
		t.Error("a result with no TLS attributes must yield no observation")
	}
}

func TestToSignals(t *testing.T) {
	p := Posture{
		Target: "x", Source: "http", TLSVersion: "1.0",
		Findings:   []Finding{{Kind: FindingDeprecatedTLS, Severity: SeverityWarning, Message: "deprecated TLS version 1.0"}},
		Handoff:    &HandoffPayload{URL: "https://trustctl.example/renew?domain=x"},
		ObservedAt: time.Now(),
	}
	sigs := ToSignals("tenant-a", p)
	if len(sigs) != 1 || sigs[0].Plane != "threat" || sigs[0].Kind != "tls.deprecated_protocol" || sigs[0].TenantID != "tenant-a" {
		t.Errorf("signal = %+v", sigs)
	}
	if sigs[0].Attributes["trustctl.handoff_url"] == "" {
		t.Error("the trustctl handoff URL should be carried in the signal attributes")
	}
	if ToSignals("t", Posture{}) != nil {
		t.Error("a clean posture should emit no signals")
	}
}

// The title may name an incident and stand in the subject of a mail. "certificate expired on 2026-12-26T04:17:22Z" did
// not say whose (DPR-1404).
func TestATitleNamesTheSite(t *testing.T) {
	for target, want := range map[string]string{
		"https://shop.corp.test/checkout": "shop.corp.test: certificate expired on 26 December 2026, 04:17 UTC",
		"https://[2001:db8::5]:8443/":     "2001:db8::5: certificate expired on 26 December 2026, 04:17 UTC",
		"mail.corp.test:993":              "mail.corp.test:993: certificate expired on 26 December 2026, 04:17 UTC",
	} {
		sigs := ToSignals("tenant-a", Posture{Target: target, Leaf: &Certificate{Subject: "CN=shop.corp.test", Issuer: "CN=Corp CA"},
			Findings: []Finding{{Kind: FindingExpired, Severity: SeverityCritical, Message: "certificate expired on 26 December 2026, 04:17 UTC"}}})
		if len(sigs) != 1 || sigs[0].Title != want || sigs[0].Summary != "Seen at "+target+", with the certificate CN=shop.corp.test of CN=Corp CA." {
			t.Errorf("%s: %+v", target, sigs)
		}
	}
}
