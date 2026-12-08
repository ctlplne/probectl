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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	probcrypto "github.com/ctlplne/probectl/internal/crypto"
)

const dnsType = "dns"

// dnsCanary queries DNS (resolver or delegation-trace mode) over UDP/TCP/DoT/DoH,
// optionally validating DNSSEC. The crypto lives entirely in miekg/dns (FIPS
// enabler intact — docs/guardrails.md G7-3).
type dnsCanary struct {
	guard *TargetGuard
	name  string
	// server is the resolver actually queried; explicitServer records whether
	// the test supplied it (SSRF-vetted) or it is the host's default (DPR-022).
	server         string
	explicitServer bool
	qtype          uint16
	transport      string // udp | tcp | dot | doh
	mode           string // resolver | trace
	dnssec         bool
	timeout        time.Duration
	// fetchKeys retrieves the signer zone's DNSKEY response (keys plus the RRSIG
	// that self-signs the keyset) for DNSSEC validation. Nil in production
	// (validateDNSSEC falls back to the real resolver query, fetchDNSKEYs); tests
	// inject it to drive validation deterministically. The keys it returns are the
	// zone's own self-published keys, trusted only once they chain to a trust
	// anchor — see validateDNSSEC (docs/guardrails.md G7-10).
	fetchKeys func(ctx context.Context, zone string) (*dns.Msg, error)
	// trustAnchors pins the DNSSEC chain-of-trust entry points. Empty means the
	// baked IANA root anchors (rootTrustAnchors); an operator pins their own DS
	// via the trust_anchor param. A keyset that does not chain to one of these is
	// never reported "secure" (docs/guardrails.md G7-9/G7-10).
	trustAnchors []*dns.DS
	// rootHints are the root-server addresses a delegation trace starts from
	// (host[:port], set via the root_hints param). Empty means the baked IANA
	// roots (rootServers in dnstrace.go); an operator points this at their own
	// root so the trace runs on an isolated/air-gapped network or against a
	// private root. Each hint is still SSRF-guarded at dial time like every
	// trace hop (DPR-023): a hint in loopback/private space needs
	// allow_private_targets, exactly as the baked roots and delegations do.
	rootHints []string
	// Tests may install a client that trusts a disposable TLS resolver. The
	// production path always constructs the hardened client in newDoHClient.
	dohClient *http.Client
}

// NewDNS builds a DNS canary. Target is the query name. Params: server (resolver
// host[:port] or DoH URL), type (A, AAAA, MX, TXT, NS, ...), transport
// (udp|tcp|dot|doh), mode (resolver|trace), dnssec (true|false).
func NewDNS(cfg Config) (Canary, error) {
	name := strings.TrimSpace(cfg.Target)
	if name == "" {
		return nil, errors.New("dns: target (the query name) is required")
	}
	c := &dnsCanary{name: dns.Fqdn(name), qtype: dns.TypeA, transport: "udp", mode: "resolver", timeout: cfg.Timeout}
	if c.timeout <= 0 {
		c.timeout = 5 * time.Second
	}
	p := cfg.Params
	c.server = strings.TrimSpace(p["server"])
	c.explicitServer = c.server != ""
	c.guard = GuardFromParams(cfg.Params)
	if v := p["type"]; v != "" {
		t, ok := dns.StringToType[strings.ToUpper(v)]
		if !ok {
			return nil, fmt.Errorf("dns: unknown record type %q", v)
		}
		c.qtype = t
	}
	switch p["transport"] {
	case "", "udp":
		c.transport = "udp"
	case "tcp", "dot", "doh":
		c.transport = p["transport"]
	default:
		return nil, fmt.Errorf("dns: unknown transport %q (want udp|tcp|dot|doh)", p["transport"])
	}
	// SSRF guard (U-002): an explicit resolver is checked before use and again
	// at dial time. DoH additionally requires a real HTTPS URL: otherwise the
	// advertised encrypted transport could send DNS questions in plaintext.
	if c.server != "" {
		host := c.server
		if c.transport == "doh" {
			u, err := url.Parse(c.server)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" {
				return nil, errors.New("dns: doh server must be an HTTPS URL without credentials, query, or fragment")
			}
			host = u.Hostname()
		} else if h, _, err := net.SplitHostPort(c.server); err == nil {
			host = h
		}
		if err := c.guard.CheckHost(host); err != nil {
			return nil, fmt.Errorf("dns: %w", err)
		}
	}
	switch p["mode"] {
	case "", "resolver":
		c.mode = "resolver"
	case "trace":
		c.mode = "trace"
	default:
		return nil, fmt.Errorf("dns: unknown mode %q (want resolver|trace)", p["mode"])
	}
	c.dnssec = p["dnssec"] == "true"
	// trust_anchor pins one or more DNSSEC trust anchors (DS records in
	// presentation format, ";"-separated) the operator trusts in place of the
	// baked IANA root anchors — e.g. a sovereign/air-gapped internal root. A
	// keyset that does not chain to a configured anchor is never "secure".
	if v := strings.TrimSpace(p["trust_anchor"]); v != "" {
		for _, part := range strings.Split(v, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			rr, err := dns.NewRR(part)
			if err != nil {
				return nil, fmt.Errorf("dns: trust_anchor %q: %w", part, err)
			}
			ds, ok := rr.(*dns.DS)
			if !ok {
				return nil, fmt.Errorf("dns: trust_anchor must be a DS record, got %s", dns.TypeToString[rr.Header().Rrtype])
			}
			c.trustAnchors = append(c.trustAnchors, ds)
		}
	}
	// root_hints overrides the root-server addresses the delegation trace starts
	// from (host[:port], ","-separated) in place of the baked IANA roots — e.g.
	// a sovereign/air-gapped internal root, or an isolated test network with no
	// route to the public roots. Unset = the baked IANA roots. Each hint is
	// SSRF-guarded at dial time like every trace hop (a loopback/private root
	// needs allow_private_targets); the port defaults to 53.
	if v := strings.TrimSpace(p["root_hints"]); v != "" {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				c.rootHints = append(c.rootHints, part)
			}
		}
	}
	if c.server == "" {
		c.server = defaultServer(c.transport)
		if c.mode == "resolver" && c.server == "" {
			return nil, errors.New("dns: resolver server required when no system resolver is available or using DoT/DoH")
		}
	}
	return c, nil
}

// Describe returns the DNS canary spec.
func (c *dnsCanary) Describe() Spec {
	return Spec{Type: dnsType, Version: "1", Description: "DNS resolver/trace query with DNSSEC validation"}
}

// Run performs one DNS measurement.
func (c *dnsCanary) Run(ctx context.Context) (Result, error) {
	start := time.Now()
	res := Result{Type: dnsType, Target: strings.TrimSuffix(c.name, "."), StartedAt: start, Attributes: map[string]string{
		"probectl.dns.qtype":     dns.TypeToString[c.qtype],
		"probectl.dns.transport": c.transport,
		"probectl.dns.mode":      c.mode,
		"probectl.dns.server":    c.server,
	}}
	if c.mode == "trace" {
		return c.runTrace(ctx, res), nil
	}
	return c.runResolver(ctx, res), nil
}

func (c *dnsCanary) runResolver(ctx context.Context, res Result) Result {
	msg, rtt, err := c.query(ctx, c.server, c.name, c.qtype, c.dnssec)
	res.Duration = time.Since(res.StartedAt)
	if err != nil {
		res.Success = false
		res.Error = err.Error()
		res.Metrics = map[string]float64{}
		return res
	}
	res.Metrics = map[string]float64{
		"dns.query.ms": round(float64(rtt)/float64(time.Millisecond), 3),
		"dns.answers":  float64(countAnswers(msg)),
	}
	res.Attributes["probectl.dns.rcode"] = dns.RcodeToString[msg.Rcode]
	res.Attributes["probectl.dns.answer"] = summarizeAnswers(msg)

	if c.dnssec {
		status := validateDNSSEC(ctx, c, msg)
		res.Attributes["probectl.dns.dnssec"] = status
		res.Metrics["dns.dnssec.secure"] = boolFloat(status == dnssecSecure)
		if status == dnssecBogus {
			res.Success = false
			res.Error = "DNSSEC validation failed (bogus)"
			return res
		}
	} else {
		res.Attributes["probectl.dns.dnssec"] = "disabled"
	}

	res.Success = msg.Rcode == dns.RcodeSuccess && countAnswers(msg) > 0
	if !res.Success && res.Error == "" {
		res.Error = fmt.Sprintf("dns rcode %s with %d answers", dns.RcodeToString[msg.Rcode], countAnswers(msg))
	}
	return res
}

// query sends one DNS query over the configured transport and returns the
// response and the round-trip time.
func (c *dnsCanary) query(ctx context.Context, server, name string, qtype uint16, dnssec bool) (*dns.Msg, time.Duration, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = c.mode == "resolver"
	if dnssec {
		m.SetEdns0(4096, true) // request DNSSEC records (DO bit)
	}
	if c.transport == "doh" {
		return c.queryDoH(ctx, server, m)
	}
	client := &dns.Client{Timeout: c.timeout}
	if c.guardsResolverDial() { // request-supplied resolver: enforce the guard at dial time too
		client.Dialer = &net.Dialer{Timeout: c.timeout, Control: c.guard.DialControl(nil)}
	}
	addr := withDefaultPort(server, "53")
	switch c.transport {
	case "tcp":
		client.Net = "tcp"
	case "dot":
		client.Net = "tcp-tls"
		client.TLSConfig = &tls.Config{ServerName: hostOnly(server), MinVersion: tls.VersionTLS12}
		addr = withDefaultPort(server, "853")
	}
	return client.ExchangeContext(ctx, m, addr)
}

func (c *dnsCanary) queryDoH(ctx context.Context, endpoint string, m *dns.Msg) (*dns.Msg, time.Duration, error) {
	wire, err := m.Pack()
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	dohClient := c.dohClient
	if dohClient == nil {
		dohClient = c.newDoHClient()
	}
	resp, err := dohClient.Do(req)
	rtt := time.Since(start)
	if err != nil {
		return nil, rtt, fmt.Errorf("doh request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return nil, rtt, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, rtt, fmt.Errorf("doh decode: %w", err)
	}
	return r, rtt, nil
}

func (c *dnsCanary) newDoHClient() *http.Client {
	client := probcrypto.HardenedHTTPClient(c.timeout)
	// A resolver redirect can disclose a DNS question to a different origin or
	// downgrade HTTPS. DoH endpoints do not need redirects; return the 3xx as a
	// failed measurement without contacting the Location target.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := client.Transport.(*http.Transport)
	transport.Proxy = nil // preserve the canary's explicit direct-resolver path
	transport.DialContext = (&net.Dialer{
		Timeout: c.timeout,
		Control: c.guard.DialControl(nil),
	}).DialContext
	return client
}

// --- helpers ---

func countAnswers(m *dns.Msg) int {
	n := 0
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.RRSIG); !ok {
			n++
		}
	}
	return n
}

// summarizeAnswers renders a compact, stable summary of the answer rdata.
func summarizeAnswers(m *dns.Msg) string {
	var parts []string
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			continue
		}
		f := strings.Fields(rr.String()) // name ttl class type rdata...
		if len(f) >= 5 {
			parts = append(parts, dns.TypeToString[rr.Header().Rrtype]+" "+strings.Join(f[4:], " "))
		}
	}
	sort.Strings(parts)
	if len(parts) > 8 {
		parts = append(parts[:8], "…")
	}
	return strings.Join(parts, ", ")
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func withDefaultPort(server, port string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, port)
}

func hostOnly(server string) string {
	if h, _, err := net.SplitHostPort(server); err == nil {
		return h
	}
	return server
}

// guardsResolverDial reports whether the SSRF guard must vet the address a
// query dials. A request-supplied resolver is vetted (U-002), and so is every
// delegation hop in trace mode, whose addresses come from DNS data the target
// zone controls. The host's own default resolver is operator infrastructure,
// not request input: on Docker (127.0.0.11) and systemd-resolved (127.0.0.53)
// hosts it is a loopback stub, and vetting it made every DNS test that named no
// server fail with an SSRF denial (DPR-022).
func (c *dnsCanary) guardsResolverDial() bool {
	return c.explicitServer || c.mode == "trace"
}

// systemResolverAddr returns the host's default resolver as host:port from
// /etc/resolv.conf, or "" when none is configured. A variable so tests can
// stand in a loopback resolver without touching the host's file.
var systemResolverAddr = func() string {
	if cc, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cc.Servers) > 0 {
		return net.JoinHostPort(cc.Servers[0], cc.Port)
	}
	return ""
}

func defaultServer(transport string) string {
	switch transport {
	case "udp", "tcp":
		if addr := systemResolverAddr(); addr != "" {
			return addr
		}
	}
	// No implicit public resolver (docs/guardrails.md G7-2). An operator
	// choosing an encrypted transport must also name the destination.
	return ""
}
