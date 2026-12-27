// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package canary

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const httpType = "http"

// defaultMaxBody caps the bytes read per probe so a huge response can't exhaust
// the agent; the body is read (not stored) only to time the full transfer.
const defaultMaxBody = 10 << 20 // 10 MiB

// httpCanary measures HTTP(S) availability with a full response-time breakdown
// (DNS / connect / TLS / TTFB / total) and throughput, and captures TLS handshake
// details (version, cipher, cert chain) into the result for the S27 TLS-posture
// plane. The crypto stays in crypto/tls + crypto/x509 (FIPS-swappable;
// docs/guardrails.md G7-3).
type httpCanary struct {
	guard *TargetGuard
	// url carries the full target INCLUDING any userinfo — the HTTP client needs
	// it to set Basic auth. It is used only to build the request and is NEVER
	// stored in a Result (ING-32): results use `redacted` instead.
	url string
	// redacted is url with any userinfo masked to REDACTED:REDACTED (OTel
	// semconv for url.full). It is what lands in Result.Target / url.full, so a
	// probe URL's basic-auth credentials never reach result storage where every
	// tenant reader could see them (docs/guardrails.md G7-6).
	redacted string
	method   string
	scheme   string
	host     string
	port     string
	body     string
	expect   []statusRange
	follow   bool
	caFile   string
	maxBody  int64
	contains string // text that the page must have
	agent    string // the User-Agent header
	timeout  time.Duration
	names    *net.Resolver // nil: that of the computer
}

// redactURLUserinfo returns u as a string with any userinfo (user:password@)
// masked to the OTel-semconv sentinel REDACTED:REDACTED (ING-32). Basic-auth
// credentials placed in a probe URL must never land in a stored Result, where
// every tenant reader of that result could see them. The request itself still
// uses the un-redacted URL so the probe can authenticate.
func redactURLUserinfo(u *url.URL) string {
	if u.User == nil {
		return u.String()
	}
	clone := *u
	clone.User = url.UserPassword("REDACTED", "REDACTED")
	return clone.String()
}

// NewHTTP builds an HTTP canary. Target is the URL. Params: method (GET),
// expect_status ("2xx,3xx" | "200" | "200-204"), follow_redirects (true),
// ca_file (extra trust anchor), body, max_body_bytes, user_agent. The historical
// insecure_skip_verify option is always rejected: certificate verification is
// a transport invariant, not an operator-tunable probe behavior.
func NewHTTP(cfg Config) (Canary, error) {
	raw := strings.TrimSpace(cfg.Target)
	if raw == "" {
		return nil, errors.New("http: target (the URL) is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("http: invalid url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("http: url scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("http: url %q has no host", raw)
	}

	c := &httpCanary{
		guard:    GuardFromParams(cfg.Params),
		url:      u.String(),
		redacted: redactURLUserinfo(u),
		method:   http.MethodGet,
		scheme:   u.Scheme,
		host:     u.Hostname(),
		follow:   true,
		maxBody:  defaultMaxBody,
		agent:    defaultUserAgent,
		timeout:  cfg.Timeout,
	}
	if c.timeout <= 0 {
		c.timeout = 10 * time.Second
	}
	if c.port = u.Port(); c.port == "" {
		if u.Scheme == "https" {
			c.port = "443"
		} else {
			c.port = "80"
		}
	}

	p := cfg.Params
	if v := strings.ToUpper(strings.TrimSpace(p["method"])); v != "" {
		c.method = v
	}
	c.body = p["body"]
	c.caFile = p["ca_file"]
	if p["follow_redirects"] == "false" {
		c.follow = false
	}
	if p["insecure_skip_verify"] == "true" {
		return nil, errors.New("http: insecure_skip_verify=true is refused — certificate verification cannot be disabled; configure ca_file for private trust")
	}
	if err := c.guard.CheckHost(c.host); err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	if v := strings.TrimSpace(p["max_body_bytes"]); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("http: invalid max_body_bytes %q", v)
		}
		c.maxBody = n
	}
	expect, err := parseExpectStatus(p["expect_status"])
	if err != nil {
		return nil, err
	}
	c.expect = expect
	if c.contains = p["expect_text"]; len(c.contains) > maxExpectText {
		return nil, fmt.Errorf("http: expect_text is longer than %d bytes", maxExpectText)
	}
	if v := strings.TrimSpace(p["user_agent"]); v != "" {
		if len(v) > maxUserAgent || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r > '~' }) {
			return nil, fmt.Errorf("http: user_agent must be printable ASCII of at most %d characters", maxUserAgent)
		}
		c.agent = v
	}
	return c, nil
}

// defaultUserAgent is what a web test calls itself. Without a name it carried the one of Go's library,
// which many sites refuse outright: Wikipedia answers it with 403, and a healthy site read as failing.
const (
	defaultUserAgent = "probectl-synthetic"
	maxUserAgent     = 256
)

// Describe returns the HTTP canary spec.
func (c *httpCanary) Describe() Spec {
	return Spec{Type: httpType, Version: "1", Description: "HTTP availability, timing breakdown, and TLS capture"}
}

// Run performs one HTTP request, timing each phase and capturing TLS details.
func (c *httpCanary) Run(ctx context.Context) (Result, error) {
	start := time.Now()
	res := Result{Type: httpType, Target: c.redacted, StartedAt: start, Metrics: map[string]float64{}, Attributes: map[string]string{
		"network.transport":     "tcp",
		"network.protocol.name": "http",
		"server.address":        c.host,
		"server.port":           c.port,
		"url.full":              c.redacted,
		"http.request.method":   c.method,
	}}
	roots, err := trustRoots("http", c.caFile)
	if err != nil {
		return res, err // configuration fault (bad ca_file) → internal error
	}

	var (
		tm      phaseTimer
		capture tlsCapture
	)
	trace := tm.clientTrace(start)

	reqCtx, cancel := context.WithTimeout(httptrace.WithClientTrace(ctx, trace), c.timeout)
	defer cancel()

	var bodyReader io.Reader
	if c.body != "" {
		bodyReader = strings.NewReader(c.body)
	}
	req, err := http.NewRequestWithContext(reqCtx, c.method, c.url, bodyReader)
	if err != nil {
		return res, fmt.Errorf("http: build request: %w", err)
	}
	req.Header.Set("User-Agent", c.agent)

	lastRequest := c
	client := &http.Client{Transport: httpProbeRoundTripper(func(request *http.Request) (*http.Response, error) {
		// Redirect destinations keep the configured probe identity, but each
		// connection must verify its own host with this probe's trust roots.
		// A transport fixed to the original host accepts the wrong certificate
		// after a redirect and cannot honor private CAs on HTTP-to-HTTPS hops.
		destination := *c
		destination.scheme, destination.host = request.URL.Scheme, request.URL.Hostname()
		destination.port = request.URL.Port()
		if destination.port == "" {
			destination.port = "80"
			if destination.scheme == "https" {
				destination.port = "443"
			}
		}
		lastRequest = &destination
		capture.clear()
		tm.clearPeer()
		transport := destination.transport(roots, &capture)
		defer transport.CloseIdleConnections()
		return transport.RoundTrip(request)
	})}
	if !c.follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	resp, err := client.Do(req)
	tm.attachTiming(&res)
	peerAddr := tm.peer()
	tlsState, tlsVerified := capture.snapshot()
	attachPeer(&res, peerAddr)
	attachTLS(&res, tlsState, tlsVerified, start)

	if err != nil {
		// A network / TLS / timeout failure is a probe failure (availability),
		// not an internal plugin error — report it as success=false.
		//
		// RTP-18: the request transport floors at TLS 1.2 + the secure cipher
		// set, so a server that only speaks TLS 1.0/1.1 or a weak-cipher-only
		// server is REJECTED at negotiation (before VerifyConnection runs), and
		// tlsState stays nil — yielding no posture at all. When an HTTPS probe
		// fails with nothing captured (and it was not a timeout/cancel), run a
		// RECORD-ONLY posture handshake that accepts legacy TLS + the broad
		// cipher set and NEVER sends the request, so S27 still sees the
		// deprecated_protocol / weak_cipher posture. This is observe-only — it
		// records a SIGNAL, never blocks (docs/guardrails.md G7-9) — and it
		// never lowers the main request's floor or trusts the peer.
		if lastRequest.scheme == "https" && tlsState == nil && !isTimeout(err) {
			if ps, pv := lastRequest.posturePeek(ctx, roots); ps != nil {
				attachTLS(&res, ps, pv, start)
			}
		}
		res.Duration = time.Since(start)
		res.Success = false
		res.Error = err.Error()
		if host := tm.timedOutLookingUp(); host != "" && isTimeout(err) {
			res.Error = "dial tcp: lookup " + host + ": i/o timeout"
		}
		if callerErr := ctx.Err(); callerErr != nil {
			res.CallerCanceled = errors.Is(err, callerErr)
		}
		return res, nil
	}
	defer func() { _ = resp.Body.Close() }()
	var finalURL *url.URL
	if resp.Request != nil {
		finalURL = resp.Request.URL
	}
	res.HTTP = &HTTPMeasurement{StatusCode: resp.StatusCode,
		TLSVerified: resp.TLS != nil && tlsVerified != nil && *tlsVerified,
		SameOrigin:  sameHTTPProbeOrigin(req.URL, finalURL)}
	if res.HTTP.TLSVerified && res.HTTP.SameOrigin {
		if peer, err := netip.ParseAddrPort(peerAddr); err == nil && peer.Addr().Zone() == "" {
			res.HTTP.PeerAddress = peer.Addr().Unmap()
		}
	}

	page := &textFinder{want: c.contains}
	n, bodyErr := drainHTTPBody(io.TeeReader(resp.Body, page), c.maxBody)
	total := time.Since(start)

	res.Metrics["http.status"] = float64(resp.StatusCode)
	res.Metrics["http.total.ms"] = round(msf(total), 3)
	res.Metrics["http.content.bytes"] = float64(n)
	if total > 0 {
		res.Metrics["http.throughput.kbps"] = round(float64(n)*8/1000/total.Seconds(), 3)
	}
	res.Attributes["http.response.status_code"] = strconv.Itoa(resp.StatusCode)
	res.Attributes["network.protocol.version"] = resp.Proto

	res.Duration = time.Since(start)
	switch {
	case !c.statusOK(resp.StatusCode):
		res.Error = fmt.Sprintf("unexpected HTTP status %d (want %s)", resp.StatusCode, describeExpect(c.expect))
	case bodyErr != nil:
		// FX-48 (F47): a reply that stops partway (a reset, a body shorter than
		// its declared length, the timeout) is a failed transfer, not a success.
		res.Error = fmt.Sprintf("response body ended early after %d bytes: %v", n, bodyErr)
	case !page.found():
		res.Error = fmt.Sprintf("the page does not contain %q (%d bytes read)", c.contains, n)
	default:
		res.Success = true
	}
	return res, nil
}

const maxExpectText = 1024

// textFinder looks for a text in what is written to it, across the pieces it
// comes in, and keeps no more of it than the text is long.
type textFinder struct {
	want string
	tail []byte
	seen bool
}

func (f *textFinder) found() bool { return f.want == "" || f.seen }

func (f *textFinder) Write(piece []byte) (int, error) {
	if !f.found() {
		f.tail = append(f.tail, piece...)
		f.seen = bytes.Contains(f.tail, []byte(f.want))
		f.tail = append(f.tail[:0], f.tail[max(0, len(f.tail)-len(f.want)+1):]...)
	}
	return len(piece), nil
}

type httpProbeRoundTripper func(*http.Request) (*http.Response, error)

func (f httpProbeRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// A canceled RoundTrip can return while its TLS callback is finishing. Keep
// both the certificate posture and its verification result in one snapshot.
type tlsCapture struct {
	mu       sync.Mutex
	state    *tls.ConnectionState
	verified *bool
}

func (c *tlsCapture) clear() {
	c.mu.Lock()
	c.state, c.verified = nil, nil
	c.mu.Unlock()
}

func (c *tlsCapture) store(state tls.ConnectionState, valid bool) {
	c.mu.Lock()
	c.state = &state
	c.verified = &valid
	c.mu.Unlock()
}

func (c *tlsCapture) snapshot() (*tls.ConnectionState, *bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state, c.verified
}

func (c *httpCanary) transport(roots *x509.CertPool, capture *tlsCapture) *http.Transport {
	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		// RED-002: do not honor ambient HTTP_PROXY/HTTPS_PROXY. A proxy is a
		// second target that can resolve/fetch private space on the agent's
		// behalf; this code path has no tenant-scoped explicit proxy allowlist,
		// so guarded canaries go direct only.
		Proxy: nil,
		// SSRF guard (U-002): every direct connection — initial, redirect hop,
		// or a rebinding re-resolution — passes the guard at dial time.
		DialContext: (&net.Dialer{
			Timeout:  c.timeout,
			Control:  c.guard.DialControl(nil),
			Resolver: c.names,
		}).DialContext,
	}
	if c.scheme == "https" {
		transport.TLSClientConfig = capturingTLS(c.host, roots, capture)
	}
	return transport
}

// capturingTLS skips the runtime's own verification and verifies in
// VerifyConnection, so the cert chain is captured even when it is invalid
// (expired/untrusted): S27 consumes the captured fields, and an invalid cert
// still fails the handshake, and with it the probe.
func capturingTLS(host string, roots *x509.CertPool, capture *tlsCapture) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			err := verifyPeer(cs, host, roots)
			capture.store(cs, err == nil)
			return err
		},
	}
}

// posturePeek runs a RECORD-ONLY TLS handshake against the target that accepts
// legacy versions (TLS 1.0+) and the broad cipher set (secure + insecure), so a
// server that only speaks deprecated TLS or a weak cipher still yields a posture
// record for S27 (deprecated_protocol / weak_cipher). It is used ONLY when the
// main request's TLS 1.2 floor rejected the handshake before anything was
// captured (RTP-18). It is observe-only: it completes the handshake, reads the
// negotiated version/cipher and chain, and NEVER sends the probe's HTTP request
// — detection is a SIGNAL, never an IPS (docs/guardrails.md G7-9). It does NOT
// lower the main request's floor, and it does NOT trust the peer (verification
// is captured as a flag, exactly as the request path does). The SSRF guard
// (U-002) is enforced on the posture dial too, so this is not an SSRF bypass.
func (c *httpCanary) posturePeek(ctx context.Context, roots *x509.CertPool) (*tls.ConnectionState, *bool) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	dialer := &net.Dialer{
		Timeout:  c.timeout,
		Control:  c.guard.DialControl(nil),
		Resolver: c.names,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(c.host, c.port))
	if err != nil {
		return nil, nil
	}
	defer func() { _ = rawConn.Close() }()

	conn := tls.Client(rawConn, &tls.Config{
		// Floor at TLS 1.0 and offer the broad cipher set so a legacy/weak-only
		// server can negotiate — this is a POSTURE observation, not the request.
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
		ServerName:   c.host,
		CipherSuites: postureCipherSuites(),
		// Observe-only: we record what the server offers; we never trust it here
		// and the chain's verification result is captured as a flag below.
		InsecureSkipVerify: true,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, nil
	}
	cs := conn.ConnectionState()
	var verified *bool
	if len(cs.PeerCertificates) > 0 {
		ok := verifyPeer(cs, c.host, roots) == nil
		verified = &ok
	}
	return &cs, verified
}

// postureCipherSuites returns every cipher suite this build implements — the
// secure set plus the insecure legacy suites (RC4/3DES/CBC) — so a posture
// handshake can negotiate with a weak-cipher-only server. These are offered
// ONLY on the observe-only posture peek, never on the request transport.
func postureCipherSuites() []uint16 {
	secure := tls.CipherSuites()
	insecure := tls.InsecureCipherSuites()
	ids := make([]uint16, 0, len(secure)+len(insecure))
	for _, cs := range secure {
		ids = append(ids, cs.ID)
	}
	for _, cs := range insecure {
		ids = append(ids, cs.ID)
	}
	return ids
}

// isTimeout reports whether err is a deadline/cancellation, so the posture peek
// is skipped on a slow/unreachable target — the server never negotiated, and a
// re-dial would only double the probe's latency.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *httpCanary) statusOK(code int) bool {
	for _, r := range c.expect {
		if code >= r.lo && code <= r.hi {
			return true
		}
	}
	return false
}

// drainHTTPBody reads at most maxBytes of the body. It returns the bytes read
// and any read error: a clean end, or reaching the cap, is nil.
func drainHTTPBody(body io.Reader, maxBytes int64) (int64, error) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	return io.Copy(io.Discard, io.LimitReader(body, maxBytes))
}

// trustRoots returns the verification root pool: the system pool plus any
// ca_file anchors, or nil to use the system pool alone. The ca_file path is
// CONSTRAINED to the operator-allowlisted directory (RED-008): test specs are
// API-supplied, so an unconstrained path lets a tenant admin read arbitrary
// agent-filesystem PEM-ish files via probe behavior. No dir configured = the
// parameter is refused outright (fail closed).
func trustRoots(probe, caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	resolved, err := ResolveCAFile(caFile)
	if err != nil {
		return nil, err
	}
	pemBytes, err := os.ReadFile(resolved)
	if err != nil {
		return nil, fmt.Errorf("%s: read ca_file: %w", probe, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%s: ca_file %q has no usable certificates", probe, caFile)
	}
	return pool, nil
}

// verifyPeer runs standard chain verification against roots (nil = system),
// checking the hostname — the same decision the runtime would make, but invoked
// after the chain has been captured.
func verifyPeer(cs tls.ConnectionState, host string, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no peer certificates presented")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
	})
	return err
}

// statusRange is an inclusive HTTP status-code range used by expect_status.
type statusRange struct{ lo, hi int }

// parseExpectStatus parses a comma list of exact codes (200), classes (2xx), and
// ranges (200-204). Empty defaults to 2xx + 3xx (available).
func parseExpectStatus(s string) ([]statusRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return []statusRange{{200, 399}}, nil
	}
	var out []statusRange
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		switch {
		case tok == "":
			continue
		case len(tok) == 3 && strings.HasSuffix(tok, "xx"):
			d := tok[0]
			if d < '1' || d > '5' {
				return nil, fmt.Errorf("http: invalid status class %q", tok)
			}
			base := int(d-'0') * 100
			out = append(out, statusRange{base, base + 99})
		case strings.Contains(tok, "-"):
			lo, hi, ok := strings.Cut(tok, "-")
			l, e1 := strconv.Atoi(strings.TrimSpace(lo))
			h, e2 := strconv.Atoi(strings.TrimSpace(hi))
			if !ok || e1 != nil || e2 != nil || l < 100 || h > 599 || l > h {
				return nil, fmt.Errorf("http: invalid status range %q", tok)
			}
			out = append(out, statusRange{l, h})
		default:
			n, e := strconv.Atoi(tok)
			if e != nil || n < 100 || n > 599 {
				return nil, fmt.Errorf("http: invalid status code %q", tok)
			}
			out = append(out, statusRange{n, n})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("http: expect_status has no valid entries")
	}
	return out, nil
}

func describeExpect(rs []statusRange) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.lo == r.hi {
			parts = append(parts, strconv.Itoa(r.lo))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.lo, r.hi))
		}
	}
	return strings.Join(parts, ",")
}

// msf converts a duration to fractional milliseconds.
func msf(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func attachPeer(res *Result, peerAddr string) {
	if peerAddr == "" {
		return
	}
	if host, port, err := net.SplitHostPort(peerAddr); err == nil {
		res.Attributes["network.peer.address"] = host
		res.Attributes["network.peer.port"] = port
	} else {
		res.Attributes["network.peer.address"] = peerAddr
	}
}

func attachTLS(res *Result, cs *tls.ConnectionState, verified *bool, start time.Time) {
	if cs == nil {
		return
	}
	// OTel semconv 1.27 standard TLS keys (ARCH-001):
	res.Attributes["tls.protocol.version"] = tlsVersionName(cs.Version)
	res.Attributes["tls.cipher.suite"] = tls.CipherSuiteName(cs.CipherSuite)
	// probectl-specific TLS detail keys (no OTel standard equivalent):
	res.Attributes["probectl.tls.resumed"] = strconv.FormatBool(cs.DidResume)
	if verified != nil {
		res.Attributes["probectl.tls.server.verified"] = strconv.FormatBool(*verified)
	}
	if len(cs.PeerCertificates) == 0 {
		return
	}
	leaf := cs.PeerCertificates[0]
	res.Attributes["probectl.tls.server.subject"] = leaf.Subject.String()
	res.Attributes["probectl.tls.server.issuer"] = leaf.Issuer.String()
	res.Attributes["probectl.tls.server.not_before"] = leaf.NotBefore.UTC().Format(time.RFC3339)
	res.Attributes["probectl.tls.server.not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
	if len(leaf.DNSNames) > 0 {
		res.Attributes["probectl.tls.server.san"] = strings.Join(leaf.DNSNames, ",")
	}
	res.Attributes["probectl.tls.server.chain"] = chainSummary(cs.PeerCertificates)
	// Capture the leaf DER (base64) so the S27 TLS-posture observer can parse the
	// full leaf (key type/size, self-signed) without re-handshaking.
	res.Attributes["probectl.tls.server.cert"] = base64.StdEncoding.EncodeToString(leaf.Raw)
	res.Metrics["http.tls.cert_expiry_days"] = round(leaf.NotAfter.Sub(start).Hours()/24, 2)
}

// chainSummary renders the presented chain as "leafCN > issuerCN > rootCN" so
// S27 can reconstruct the chain shape from one captured field.
func chainSummary(chain []*x509.Certificate) string {
	parts := make([]string, 0, len(chain))
	for _, cert := range chain {
		cn := cert.Subject.CommonName
		if cn == "" {
			cn = cert.Subject.String()
		}
		parts = append(parts, cn)
	}
	return strings.Join(parts, " > ")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
