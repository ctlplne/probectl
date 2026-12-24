// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package opendata

import (
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// IOCStore is the shared, tenant-agnostic indicator store (S28). Feeds load IOCs
// into it (the index is rebuilt atomically on refresh); the threat plane scores
// flows / connections / DNS / certs against it. Open threat-intel is ingested
// ONCE and shared across tenants; a match is stored on a tenant-scoped record, so
// the tenant boundary is enforced where the match lands, not here (PRD §3).
type IOCStore struct {
	mu      sync.RWMutex
	ips     map[string]IOCMatch
	domains map[string]IOCMatch
	certs   map[string]IOCMatch // SHA1, lowercase hex
	ja3     map[string]IOCMatch
	cidrs   []cidrEntry
	sources map[string]int // source name -> ioc count
}

type cidrEntry struct {
	prefix netip.Prefix
	match  IOCMatch
}

// NewIOCStore returns an empty store.
func NewIOCStore() *IOCStore {
	return &IOCStore{
		ips: map[string]IOCMatch{}, domains: map[string]IOCMatch{},
		certs: map[string]IOCMatch{}, ja3: map[string]IOCMatch{}, sources: map[string]int{},
	}
}

func toMatch(i IOC) IOCMatch {
	return IOCMatch{Type: i.Type, Indicator: i.Value, Source: i.Source, Category: i.Category, Confidence: i.Confidence, License: i.License}
}

// keep files a match under its indicator. When two feeds list the same one, the
// surer feed names it, and the first by name when they are equally sure.
func keep(index map[string]IOCMatch, indicator string, m IOCMatch) {
	have, taken := index[indicator]
	if !taken || m.Confidence > have.Confidence || m.Confidence == have.Confidence && m.Source < have.Source {
		index[indicator] = m
	}
}

// Load atomically rebuilds the index from the union of IOCs (across all sources).
// Malformed indicators are skipped (the feed body is untrusted input), and so are those that
// cover addresses inside networks.
func (s *IOCStore) Load(iocs []IOC) {
	ips := map[string]IOCMatch{}
	domains := map[string]IOCMatch{}
	certs := map[string]IOCMatch{}
	ja3 := map[string]IOCMatch{}
	var cidrs []cidrEntry
	counts := map[string]int{}

	for _, i := range iocs {
		m := toMatch(i)
		ok := true
		switch i.Type {
		case IOCTypeIP:
			if addr, err := netip.ParseAddr(i.Value); err == nil && publicRange(netip.PrefixFrom(addr, addr.BitLen())) {
				keep(ips, addr.String(), m)
			} else {
				ok = false
			}
		case IOCTypeCIDR:
			if p, err := netip.ParsePrefix(i.Value); err == nil && publicRange(p) {
				cidrs = append(cidrs, cidrEntry{prefix: p.Masked(), match: m})
			} else {
				ok = false
			}
		case IOCTypeDomain:
			keep(domains, strings.ToLower(strings.TrimSuffix(i.Value, ".")), m)
		case IOCTypeURL:
			// Nothing probectl watches carries a whole URL. An address in place of
			// a host name is a machine set up to serve the file, so contact with it
			// counts. A host name may be shared by many innocent sites and is not
			// used.
			if u, err := url.Parse(strings.TrimSpace(i.Value)); err != nil {
				ok = false
			} else if addr, err := netip.ParseAddr(u.Hostname()); err == nil && publicRange(netip.PrefixFrom(addr, addr.BitLen())) {
				m.Type, m.Indicator = IOCTypeIP, addr.String()
				keep(ips, m.Indicator, m)
			}
		case IOCTypeCertSHA1:
			keep(certs, strings.ToLower(i.Value), m)
		case IOCTypeJA3:
			keep(ja3, strings.ToLower(i.Value), m)
		default:
			ok = false
		}
		if ok {
			counts[i.Source]++
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ips, s.domains, s.certs, s.ja3, s.cidrs, s.sources = ips, domains, certs, ja3, cidrs, counts
}

// ScoreIP returns matches for an IP — an exact hit plus any containing CIDR.
func (s *IOCStore) ScoreIP(ip string) []IOCMatch {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []IOCMatch
	if m, ok := s.ips[addr.String()]; ok {
		out = append(out, m)
	}
	for _, c := range s.cidrs {
		if c.prefix.Contains(addr) {
			out = append(out, c.match)
		}
	}
	return out
}

// ScoreDomain returns a match for a domain (exact, lowercased).
func (s *IOCStore) ScoreDomain(domain string) []IOCMatch {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m, ok := s.domains[d]; ok {
		return []IOCMatch{m}
	}
	return nil
}

// ScoreCert returns matches for a certificate SHA1 and/or a JA3 fingerprint — the
// SSLBL tie to the S27 TLS observer.
func (s *IOCStore) ScoreCert(sha1, ja3Fingerprint string) []IOCMatch {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []IOCMatch
	if sha1 != "" {
		if m, ok := s.certs[strings.ToLower(sha1)]; ok {
			out = append(out, m)
		}
	}
	if ja3Fingerprint != "" {
		if m, ok := s.ja3[strings.ToLower(ja3Fingerprint)]; ok {
			out = append(out, m)
		}
	}
	return out
}

// Count returns the total number of indicators loaded.
func (s *IOCStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, c := range s.sources {
		n += c
	}
	return n
}

// sources returns the per-source indicator counts, sorted by name (the operator
// status / AUP matrix).
func (s *IOCStore) sourceCounts() []SourceCount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SourceCount, 0, len(s.sources))
	for name, n := range s.sources {
		out = append(out, SourceCount{Source: name, Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// SourceCount is one feed's contribution to the store.
type SourceCount struct {
	Source string `json:"source"`
	Count  int    `json:"count"`
}
