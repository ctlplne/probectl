// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package crypto

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/http/httpproxy"
)

// An internal destination is one host or private address range a tenant's
// admin approved for that tenant's outbound deliveries (alert webhooks, Slack,
// Teams, PagerDuty and Opsgenie overrides). The SSRF guard stays deny-by-
// default: only an exact hostname or a narrow private CIDR is admitted, only
// over HTTPS, and loopback, link-local (cloud metadata), multicast,
// unspecified, this-network and broadcast addresses are refused whatever the
// list says (docs/guardrails.md G7-12).

// InternalDestination is one approved entry: an exact hostname or a prefix.
type InternalDestination struct {
	Host   string
	Prefix netip.Prefix
}

// InternalDestinations is a tenant's approved list.
type InternalDestinations []InternalDestination

const (
	minInternalPrefixV4 = 16
	minInternalPrefixV6 = 48
)

var (
	internalHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	// Ranges no approval can open: loopback, link-local (169.254.169.254 is
	// cloud metadata), multicast, unspecified, this-network and broadcast.
	forbiddenRanges = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// alwaysForbidden reports an address no internal-destination approval admits.
func alwaysForbidden(a netip.Addr) bool {
	a = ReachedAddr(a)
	for _, p := range forbiddenRanges {
		if p.Contains(a) {
			return true
		}
	}
	return !a.IsValid() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

// internalAddr reports an address the guard refuses by default but an
// approval may admit: RFC 1918, unique-local IPv6 and carrier-grade NAT.
func internalAddr(a netip.Addr) bool {
	a = ReachedAddr(a)
	return reservedAddr(a) != nil && !alwaysForbidden(a)
}

// ParseInternalDestination validates one entry: an exact DNS hostname (no
// wildcard, not localhost) or a private address or CIDR no wider than /16
// (IPv4) or /48 (IPv6) that lies wholly inside internal ranges.
func ParseInternalDestination(raw string) (InternalDestination, error) {
	v := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if v == "" {
		return InternalDestination{}, errors.New("an internal destination is a hostname, an address or a CIDR")
	}
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return InternalDestination{}, fmt.Errorf("%q is not a CIDR", raw)
		}
		return internalPrefix(p.Masked(), raw)
	}
	if a, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
		return internalPrefix(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), raw)
	}
	if !internalHostname.MatchString(v) || len(v) > 253 || numericHost(v) {
		return InternalDestination{}, fmt.Errorf("%q is not an exact hostname (wildcards are not accepted)", raw)
	}
	if v == "localhost" || strings.HasSuffix(v, ".localhost") {
		return InternalDestination{}, fmt.Errorf("%q names loopback, which is never an allowed destination", raw)
	}
	return InternalDestination{Host: v}, nil
}

func internalPrefix(p netip.Prefix, raw string) (InternalDestination, error) {
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return InternalDestination{}, fmt.Errorf("%q is not a valid address range", raw)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	if !p.IsValid() {
		return InternalDestination{}, fmt.Errorf("%q is not a valid address range", raw)
	}
	if (p.Addr().Is4() && p.Bits() < minInternalPrefixV4) || (p.Addr().Is6() && p.Bits() < minInternalPrefixV6) {
		return InternalDestination{}, fmt.Errorf("%q is wider than /%d (IPv4) or /%d (IPv6); approve the receivers' own range", raw, minInternalPrefixV4, minInternalPrefixV6)
	}
	for _, f := range forbiddenRanges {
		if f.Overlaps(p) {
			return InternalDestination{}, fmt.Errorf("%q overlaps loopback, link-local, metadata or another range that is never allowed", raw)
		}
	}
	if !internalAddr(p.Addr()) || !internalAddr(lastAddr(p)) {
		return InternalDestination{}, fmt.Errorf("%q is not a private (RFC 1918, unique-local or carrier-grade NAT) range; public destinations need no approval", raw)
	}
	return InternalDestination{Prefix: p}, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	host := p.Addr().BitLen() - p.Bits()
	for i := len(b) - 1; i >= 0 && host > 0; i-- {
		n := min(host, 8)
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// numericHost reports an all-numeric or hex-encoded host, an address smuggled
// past parsers rather than a name.
func numericHost(h string) bool {
	for _, l := range strings.Split(h, ".") {
		rest := strings.TrimPrefix(l, "0x")
		if strings.Trim(rest, "0123456789abcdef") != "" || (rest == l && strings.Trim(l, "0123456789") != "") {
			return false
		}
	}
	return true
}

// String is the entry's canonical form.
func (d InternalDestination) String() string {
	if d.Host != "" {
		return d.Host
	}
	if d.Prefix.Bits() == d.Prefix.Addr().BitLen() {
		return d.Prefix.Addr().String()
	}
	return d.Prefix.String()
}

func (ds InternalDestinations) hostApproved(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range ds {
		if d.Host != "" && d.Host == host {
			return true
		}
	}
	return false
}

func (ds InternalDestinations) addrApproved(a netip.Addr) bool {
	a = ReachedAddr(a)
	if !internalAddr(a) {
		return false
	}
	for _, d := range ds {
		if d.Prefix.IsValid() && d.Prefix.Contains(a) {
			return true
		}
	}
	return false
}

// PermitsHost reports whether a URL host the default guard refuses is
// approved: an exact approved hostname, or a literal internal address inside
// an approved range.
func (ds InternalDestinations) PermitsHost(host string) bool {
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return ds.addrApproved(a)
	}
	return ds.hostApproved(host)
}

// Covers reports whether any entry applies to the URL host, so the caller
// needs the approved client rather than the default guarded one.
func (ds InternalDestinations) Covers(host string) bool {
	return len(ds) != 0 && ds.PermitsHost(host)
}

// GuardedHTTPClientForInternal is GuardedHTTPClientWithCAFile for one approved
// destination. The dialer still refuses every always-forbidden address; it
// admits an internal address only when it lies in an approved range, or when
// urlHost is an approved hostname (whose resolved internal addresses the
// admin vouched for). Redirects are refused, so an approved receiver cannot
// bounce the request elsewhere. HTTPS stays mandatory at the caller.
func GuardedHTTPClientForInternal(timeout time.Duration, caFile string, ds InternalDestinations, urlHost string) (*http.Client, error) {
	tlsCfg, err := HardenedClientTLSConfigWithCAFile(caFile)
	if err != nil {
		return nil, err
	}
	byName := ds.hostApproved(strings.Trim(urlHost, "[]"))
	permit := func(a netip.Addr) bool { return internalAddr(a) && (byName || ds.addrApproved(a)) }
	c := guardedHTTPClient(timeout, tlsCfg, envProxyAddrs(httpproxy.FromEnvironment()), permit)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}
