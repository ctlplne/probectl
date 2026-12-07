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
	"time"

	"github.com/miekg/dns"
)

// rootServers are IANA root-server IPs (root hints). A trace starts here and
// follows the delegations down. They are stable anycast addresses.
var rootServers = []string{
	"198.41.0.4",   // a.root-servers.net
	"199.9.14.201", // b.root-servers.net
	"192.33.4.12",  // c.root-servers.net
	"192.5.5.241",  // f.root-servers.net
}

// runTrace walks the delegation from the root to the authoritative server,
// recording each zone cut. Trace always uses UDP (iterative resolution).
func (c *dnsCanary) runTrace(ctx context.Context, res Result) Result {
	chain, total, err := c.trace(ctx)
	res.Duration = time.Since(res.StartedAt)
	if err != nil && len(chain) <= 1 {
		res.Success = false
		res.Error = err.Error()
		res.Metrics = map[string]float64{}
		return res
	}
	res.Metrics = map[string]float64{
		"dns.query.ms":   round(float64(total)/float64(time.Millisecond), 3),
		"dns.trace.hops": float64(len(chain)),
	}
	res.Attributes["probectl.dns.trace"] = strings.Join(chain, " > ")
	res.Success = err == nil && len(chain) > 1
	if !res.Success && res.Error == "" {
		res.Error = "trace did not reach an authoritative answer"
	}
	return res
}

func (c *dnsCanary) trace(ctx context.Context) (chain []string, total time.Duration, err error) {
	// Every hop's address comes from DNS data (root hints, then the glue each
	// zone hands back), so each dial is vetted like any resolved target
	// (DPR-023): a delegation that points at loopback, RFC1918, link-local or
	// the cloud-metadata address is refused unless the test carries the
	// audited allow_private_targets override.
	client := &dns.Client{Timeout: c.timeout, Net: "udp",
		Dialer: &net.Dialer{Timeout: c.timeout, Control: c.guard.DialControl(nil)}}
	// Start from the operator-configured root hints when set, otherwise the
	// baked IANA roots. A configured root lets the trace run on an isolated or
	// air-gapped network, or against a private root (see root_hints in NewDNS).
	roots := c.traceRoots()
	servers := roots
	chain = []string{"."}

	for hop := 0; hop < 16; hop++ {
		m := new(dns.Msg)
		m.SetQuestion(c.name, c.qtype)
		m.RecursionDesired = false

		resp, rtt, qerr := exchangeAny(ctx, client, m, servers)
		total += rtt
		if qerr != nil {
			return chain, total, fmt.Errorf("trace query failed: %w", qerr)
		}

		// An authoritative server answered (data, NODATA, or NXDOMAIN).
		if resp.Authoritative || len(resp.Answer) > 0 || resp.Rcode == dns.RcodeNameError {
			chain = append(chain, fmt.Sprintf("authoritative (%s)", dns.RcodeToString[resp.Rcode]))
			return chain, total, nil
		}

		next, zone := c.referral(ctx, client, resp, roots)
		if len(next) == 0 {
			return chain, total, fmt.Errorf("no usable delegation below %s", zone)
		}
		chain = append(chain, zone)
		servers = next
	}
	return chain, total, fmt.Errorf("too many delegations")
}

// traceRoots preserves the operator's root-hint choice for both the target
// walk and a nameserver-name lookup when a referral has no glue.
func (c *dnsCanary) traceRoots() []string {
	if len(c.rootHints) > 0 {
		return c.rootHints
	}
	return rootServers
}

// referral extracts the next set of nameserver IPs and the delegated zone from a
// referral response, preferring glue and resolving a missing address only from
// the same roots the operator selected (docs/guardrails.md G7-2).
func (c *dnsCanary) referral(ctx context.Context, client *dns.Client, resp *dns.Msg, roots []string) (servers []string, zone string) {
	servers, zone = referralGlue(resp)
	if len(servers) != 0 {
		return servers, zone
	}
	// Untrusted responses can list many NS names. Bound the number of extra
	// lookups as well as the depth of each lookup.
	const maxNoGlueNameservers = 4
	tried := 0
	for _, rr := range resp.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			if tried == maxNoGlueNameservers {
				break
			}
			tried++
			if ips := resolveA(ctx, client, ns.Ns, roots); len(ips) > 0 {
				return ips, zone
			}
		}
	}
	return nil, zone
}

func referralGlue(resp *dns.Msg) (servers []string, zone string) {
	glue := map[string]string{}
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok {
			glue[strings.ToLower(a.Header().Name)] = a.A.String()
		}
	}
	for _, rr := range resp.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		zone = ns.Header().Name
		if ip := glue[strings.ToLower(ns.Ns)]; ip != "" {
			servers = append(servers, ip)
		}
	}
	return servers, zone
}

func exchangeAny(ctx context.Context, client *dns.Client, m *dns.Msg, servers []string) (*dns.Msg, time.Duration, error) {
	var lastErr error
	for _, s := range servers {
		resp, rtt, err := client.ExchangeContext(ctx, m, withDefaultPort(s, "53"))
		if err == nil {
			return resp, rtt, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no servers to query")
	}
	return nil, 0, lastErr
}

// resolveA walks an NS hostname from the selected roots without a recursive
// resolver. A second no-glue referral cannot bootstrap itself, so it fails
// closed instead of sending the hostname to an undeclared third party.
func resolveA(ctx context.Context, client *dns.Client, host string, roots []string) []string {
	servers := roots
	for hop := 0; hop < 16 && len(servers) > 0; hop++ {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(host), dns.TypeA)
		m.RecursionDesired = false
		resp, _, err := exchangeAny(ctx, client, m, servers)
		if err != nil {
			return nil
		}
		var ips []string
		for _, rr := range resp.Answer {
			if a, ok := rr.(*dns.A); ok && strings.EqualFold(a.Header().Name, m.Question[0].Name) {
				ips = append(ips, a.A.String())
			}
		}
		if len(ips) > 0 {
			return ips
		}
		if resp.Authoritative || resp.Rcode != dns.RcodeSuccess {
			return nil
		}
		servers, _ = referralGlue(resp)
	}
	return nil
}
