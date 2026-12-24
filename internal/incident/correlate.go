// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package incident

import (
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// related reports whether sig belongs to an open incident: the signal must be
// close in time to the incident's activity AND share a target/prefix with it.
// This is the S17 "basic correlation grouping (time + target/prefix proximity)".
func related(inc *Incident, sig Signal, window time.Duration) bool {
	if inc.Status != StatusOpen {
		return false
	}
	if repeats(inc, sig) {
		return true
	}
	if !withinWindow(sig.OccurredAt, inc.StartedAt, inc.LastSeenAt, window) {
		return false
	}
	if inc.IdentityLookupAttempted || sig.IdentityLookupAttempted {
		// An authenticated lookup that was unresolved or unavailable cannot
		// silently fall back to a reused RFC1918 address, even after restart.
		return inc.IdentityLookupAttempted && sig.IdentityLookupAttempted &&
			inc.TenantID == sig.TenantID && inc.IdentityContextID != "" &&
			inc.IdentityEntityID != "" &&
			inc.IdentityContextID == sig.IdentityContextID &&
			inc.IdentityEntityID == sig.IdentityEntityID
	}
	return targetsRelated(inc.Target, inc.Prefix, sig.Target, sig.Prefix)
}

// repeats reports whether sig is the finding that inc is about, seen again.
func repeats(inc *Incident, sig Signal) bool {
	return sig.RepeatWithin > 0 && !inc.IdentityLookupAttempted && !sig.IdentityLookupAttempted &&
		inc.Target != "" && inc.Target == sig.Target && inc.Title == sig.Title &&
		withinWindow(sig.OccurredAt, inc.StartedAt, inc.LastSeenAt, sig.RepeatWithin)
}

// withinWindow allows a signal up to window before the incident started and up to
// window after its last activity (so a burst stays one incident, but a much-later
// recurrence opens a new one).
func withinWindow(t, start, last time.Time, window time.Duration) bool {
	if t.Before(start.Add(-window)) {
		return false
	}
	return !t.After(last.Add(window))
}

// targetsRelated is true when an incident and a signal concern the same target or
// overlapping address space — the cross-plane join (a network alert on an IP and
// a BGP event on the prefix that contains it correlate).
func targetsRelated(incTarget, incPrefix, sigTarget, sigPrefix string) bool {
	if incTarget != "" && incTarget == sigTarget {
		return true
	}
	// One host, two services: a synthetic alert names the probed port
	// (host:port). Two DIFFERENT ports on the same host are different services
	// whose failures are not one incident; a bare host from any other plane
	// (a BGP prefix, a device, an eBPF edge, a TLS finding) still joins either.
	if incHost, incPort, ok := splitServiceTarget(incTarget); ok {
		if sigHost, sigPort, ok := splitServiceTarget(sigTarget); ok && incHost == sigHost {
			return incPort == "" || sigPort == "" || incPort == sigPort
		}
	}
	// The signal's IP target inside the incident's prefix (or vice versa).
	if ipInPrefix(sigTarget, incPrefix) || ipInPrefix(incTarget, sigPrefix) {
		return true
	}
	// Overlapping prefixes (e.g. a /24 incident and a more-specific /25 signal).
	if prefixesOverlap(incPrefix, sigPrefix) {
		return true
	}
	return false
}

// TargetsRelated is the correlator's cross-plane join, for readers: whether
// an incident anchored on incTarget/incPrefix concerns the subject
// target/prefix. A reader asking about a host must find the incident the
// correlator grouped under the prefix that holds it, and the reverse
// (DPR-298).
func TargetsRelated(incTarget, incPrefix, target, prefix string) bool {
	return targetsRelated(incTarget, incPrefix, target, prefix)
}

// splitServiceTarget splits a target into its host and port ("" when there is no
// port). An IP address and a full DNS name are hosts: when a name stops resolving,
// the DNS test of the name and the web test of its page fail for one reason. A
// prefix, or a word without a dot such as a service or an AS, is no host.
func splitServiceTarget(target string) (host, port string, ok bool) {
	if strings.Contains(target, "://") {
		// A URL names a service too (a TLS finding is keyed by the probed URL):
		// its host, and its explicit port or the scheme's default.
		u, err := url.Parse(target)
		if err != nil {
			return "", "", false
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"https": "443", "http": "80"}[strings.ToLower(u.Scheme)]
		}
		host, ok = hostOf(u.Hostname())
		return host, port, ok
	}
	if host, ok = hostOf(target); ok {
		return host, "", true
	}
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, ok = hostOf(h)
		return host, p, ok
	}
	return "", "", false
}

// hostOf returns an IP address or a full DNS name in one spelling.
func hostOf(name string) (string, bool) {
	if a, err := netip.ParseAddr(name); err == nil {
		return a.String(), true
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	odd := strings.ContainsFunc(name, func(r rune) bool {
		return r != '.' && r != '-' && r != '_' && (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	return name, strings.Contains(name, ".") && !odd
}

// asAddr extracts an IP from a target that may be a bare IP, a host:port, or a
// URL host. A non-IP host (a DNS name) yields ok=false (matched only by exact
// string equality elsewhere).
func asAddr(target string) (netip.Addr, bool) {
	if target == "" {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(target); err == nil {
		return a, true
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		if a, err := netip.ParseAddr(host); err == nil {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func ipInPrefix(target, prefix string) bool {
	if target == "" || prefix == "" {
		return false
	}
	addr, ok := asAddr(target)
	if !ok {
		return false
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false
	}
	return p.Contains(addr)
}

func prefixesOverlap(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	pa, err := netip.ParsePrefix(a)
	if err != nil {
		return false
	}
	pb, err := netip.ParsePrefix(b)
	if err != nil {
		return false
	}
	return pa.Contains(pb.Addr()) || pb.Contains(pa.Addr())
}
