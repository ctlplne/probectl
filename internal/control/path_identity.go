// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/opendata"
	"github.com/ctlplne/probectl/internal/path"
)

// hopIdentity names the responders on a served path: who holds each public
// address (ASN, AS name, prefix, exchange) from the deployment's open-data
// enricher, where it is when the enricher knows and the operator's own table
// does not, and its reverse-DNS name when the deployment turned that on.
// Nothing is stored: names are attached each time a path is served.
type hopIdentity struct {
	ips    *opendata.Enricher // nil: no open-data source configured
	names  *reverseNames      // nil: PROBECTL_PATH_RDNS is off
	budget time.Duration
}

// WithHopIdentity attaches hop naming. ips is the deployment's open-data
// enricher (nil when none is configured); reverseDNS turns on reverse-DNS
// names for public responders. With neither, hops are served unnamed.
func (s *Server) WithHopIdentity(ips *opendata.Enricher, reverseDNS bool) *Server {
	h := &hopIdentity{ips: ips, budget: hopIdentityBudget}
	if reverseDNS {
		h.names = newReverseNames(net.DefaultResolver)
	}
	if h.ips != nil || h.names != nil {
		s.hopIdentity = h
	}
	return s
}

const (
	// hopIdentityBudget bounds the lookups for one served path. A hop whose
	// lookup does not finish in time is served unnamed: open data degrades,
	// it never holds a response (docs/guardrails.md G7-10).
	hopIdentityBudget  = 2 * time.Second
	hopIdentityWorkers = 8
)

// Enrich names every public responder on the given paths. The paths share
// one lookup budget: a history of many rounds looks each address up once.
func (h *hopIdentity) Enrich(ctx context.Context, paths ...*path.Path) {
	if h == nil {
		return
	}
	ips := publicResponders(paths)
	if len(ips) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, h.budget)
	defer cancel()
	found := h.lookupAll(ctx, ips)
	for _, p := range paths {
		for i := range p.Hops {
			for j := range p.Hops[i].Nodes {
				if name, ok := found[p.Hops[i].Nodes[j].IP]; ok {
					name.applyTo(&p.Hops[i].Nodes[j])
				}
			}
		}
	}
}

type hopName struct {
	network *path.HopNetwork
	geo     *path.HopGeo
	host    string
}

func (n hopName) applyTo(node *path.HopNode) {
	if n.network != nil {
		network := *n.network
		node.Network = &network
	}
	// The operator's own location table wins over the open-data estimate.
	if node.Geo == nil && n.geo != nil {
		geo := *n.geo
		node.Geo = &geo
	}
	if n.host != "" {
		node.Hostname = n.host
	}
}

func (h *hopIdentity) lookupAll(ctx context.Context, ips []string) map[string]hopName {
	out := make(map[string]hopName, len(ips))
	var mu sync.Mutex
	var wg sync.WaitGroup
	work := make(chan string)
	for range min(hopIdentityWorkers, len(ips)) {
		wg.Go(func() {
			for ip := range work {
				name := h.lookup(ctx, ip)
				mu.Lock()
				out[ip] = name
				mu.Unlock()
			}
		})
	}
	for _, ip := range ips {
		work <- ip
	}
	close(work)
	wg.Wait()
	return out
}

func (h *hopIdentity) lookup(ctx context.Context, ip string) hopName {
	var name hopName
	if h.ips != nil {
		if e, err := h.ips.Enrich(ctx, ip); err == nil {
			name.network = networkOf(e)
			name.geo = geoOf(e)
		}
	}
	if h.names != nil {
		name.host = h.names.lookup(ctx, ip)
	}
	return name
}

func networkOf(e opendata.Enrichment) *path.HopNetwork {
	n := path.HopNetwork{ASN: e.ASN, Name: e.ASName, Prefix: e.Prefix, Country: e.CountryCode}
	if len(e.IXPs) > 0 {
		n.IXP = e.IXPs[0].Name
	}
	if n.ASN == 0 && n.Name == "" && n.Prefix == "" && n.IXP == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, src := range e.Sources {
		if src.Source != "" && !seen[src.Source] {
			seen[src.Source] = true
			n.Sources = append(n.Sources, src.Source)
		}
	}
	return &n
}

func geoOf(e opendata.Enrichment) *path.HopGeo {
	if e.Latitude == 0 && e.Longitude == 0 {
		return nil
	}
	return &path.HopGeo{Lat: e.Latitude, Lon: e.Longitude, City: e.City, Country: e.CountryCode, Source: "open-data"}
}

// nonPublicRanges are global-unicast blocks that still never belong to the
// public internet. Their addresses are a tenant's own (shared address space,
// lab benchmarking) or unassigned, so they are never sent to a lookup.
var nonPublicRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved
}

// publicHop reports whether ip is a public internet address. Only those are
// looked up: a private hop is the tenant's own, and asking an outside source
// or a shared resolver about it could leak it or name another tenant's
// network (docs/guardrails.md G7-1).
func publicHop(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range nonPublicRanges {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func publicResponders(paths []*path.Path) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		if p == nil {
			continue
		}
		for _, h := range p.Hops {
			for _, n := range h.Nodes {
				if !seen[n.IP] && publicHop(n.IP) {
					seen[n.IP] = true
					out = append(out, n.IP)
				}
			}
		}
	}
	return out
}

// reverseNames is a bounded, expiring cache of reverse-DNS names. A failed
// lookup is cached for less time than a found name, and a lookup cut short by
// the request's budget is not cached at all.
type reverseNames struct {
	resolver interface {
		LookupAddr(ctx context.Context, addr string) ([]string, error)
	}
	now func() time.Time

	mu      sync.Mutex
	entries map[string]reverseEntry
}

type reverseEntry struct {
	name    string
	expires time.Time
}

const (
	reverseNameTTL    = time.Hour
	reverseMissTTL    = 10 * time.Minute
	reverseMaxEntries = 65536
)

func newReverseNames(resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}) *reverseNames {
	return &reverseNames{resolver: resolver, now: time.Now, entries: map[string]reverseEntry{}}
}

func (r *reverseNames) lookup(ctx context.Context, ip string) string {
	now := r.now()
	r.mu.Lock()
	if e, ok := r.entries[ip]; ok && now.Before(e.expires) {
		r.mu.Unlock()
		return e.name
	}
	r.mu.Unlock()

	names, err := r.resolver.LookupAddr(ctx, ip)
	if err != nil && ctx.Err() != nil {
		return "" // our budget ran out, not the resolver's answer
	}
	name, ttl := "", reverseMissTTL
	if err == nil && len(names) > 0 {
		if name = cleanHostname(names[0]); name != "" {
			ttl = reverseNameTTL
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) >= reverseMaxEntries {
		r.evict(now)
	}
	r.entries[ip] = reverseEntry{name: name, expires: now.Add(ttl)}
	return name
}

// evict drops expired entries, then arbitrary ones, until there is room.
func (r *reverseNames) evict(now time.Time) {
	for ip, e := range r.entries {
		if !now.Before(e.expires) {
			delete(r.entries, ip)
		}
	}
	for ip := range r.entries {
		if len(r.entries) < reverseMaxEntries {
			return
		}
		delete(r.entries, ip)
	}
}

// cleanHostname accepts a resolver's answer only when it is a plausible DNS
// name: the answer is untrusted data from outside the deployment
// (docs/guardrails.md G7-10), and it is shown in the console.
func cleanHostname(name string) string {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return ""
	}
	for _, c := range name {
		ok := c == '.' || c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !ok {
			return ""
		}
	}
	return strings.ToLower(name)
}
