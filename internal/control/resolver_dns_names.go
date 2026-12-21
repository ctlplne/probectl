// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/ai/author"
	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/l7redact"
	"github.com/ctlplne/probectl/internal/metrics"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/threat"
)

// Resolver names for test discovery (FX-48, F45). Discovery reads the
// busiest kept names with at least discoverDNSMinLookups lookups.
const (
	discoverDNSLimit      = 20
	discoverDNSMinLookups = 2

	metricResolverNameMinutes = "probectl_resolver_dns_name_minutes_total"
	metricResolverNamesLeft   = "probectl_resolver_dns_names_left_total"
)

// undiscoverableDNSSuffixes are special-use names (RFC 6761, RFC 6762, RFC
// 7686, RFC 8375) and the reverse-lookup tree: never a test target.
var undiscoverableDNSSuffixes = []string{"arpa", "local", "localhost", "invalid", "onion"}

// discoverableDNSName reports whether a reduced registered domain can become
// a DNS test target: a dotted name with no identifier placeholder, outside
// the special-use and reverse-lookup trees.
func discoverableDNSName(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 || !strings.Contains(domain, ".") ||
		strings.Contains(domain, l7redact.Placeholder) || domain != strings.ToLower(domain) {
		return false
	}
	for _, suffix := range undiscoverableDNSSuffixes {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return false
		}
	}
	return true
}

// resolverNameCounts reduces one resolver minute's lookups to per-domain
// counts of the discoverable names, with the minute they fell in. Every
// lookup of a submitted minute falls in that minute.
func resolverNameCounts(lookups []threat.DNSObservation) (time.Time, []store.ResolverDNSNameCount) {
	var minute time.Time
	byDomain := map[string]*store.ResolverDNSNameCount{}
	for _, lookup := range lookups {
		domain := strings.ToLower(lookup.QName)
		if !discoverableDNSName(domain) {
			continue
		}
		at := lookup.At.UTC()
		if minute.IsZero() {
			minute = at.Truncate(time.Minute)
		}
		count := byDomain[domain]
		if count == nil {
			count = &store.ResolverDNSNameCount{Domain: domain}
			byDomain[domain] = count
		}
		count.Lookups++
		if at.After(count.LastSeen) {
			count.LastSeen = at
		}
	}
	out := make([]store.ResolverDNSNameCount, 0, len(byDomain))
	for _, count := range byDomain {
		out = append(out, *count)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return minute, out
}

// resolverNameMetrics registers the recorder's counters once.
func (s *Server) resolverNameMetrics() (map[string]*metrics.Counter, *metrics.Counter) {
	s.resolverNameMetricsOnce.Do(func() {
		if s.metrics == nil {
			return
		}
		s.resolverNameMinutes = s.metrics.LabeledCounter(metricResolverNameMinutes,
			"Resolver lookup minutes by what their names did for test discovery: counted, repeated (already counted) or failed.",
			"outcome", []string{"counted", "repeated", "failed"})
		s.resolverNamesLeft = s.metrics.Counter(metricResolverNamesLeft,
			"New registered domains left uncounted because the tenant's day already held its maximum.")
	})
	return s.resolverNameMinutes, s.resolverNamesLeft
}

// recordResolverNames adds one bound resolver's minute of reduced lookups to
// the tenant's per-domain counts. It never fails the minute: the detectors
// have already judged it, so a failed write is logged and counted.
func (s *Server) recordResolverNames(ctx context.Context, tenant, resolver string, lookups []threat.DNSObservation) {
	if s.pool == nil || s.cfg == nil || s.cfg.DNSTapNameDays <= 0 || tenant == "" {
		return
	}
	minute, counts := resolverNameCounts(lookups)
	if len(counts) == 0 {
		return
	}
	outcomes, left := s.resolverNameMetrics()
	var receipt store.ResolverDNSNameReceipt
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		receipt, err = store.ResolverDNSNames{}.RecordMinute(ctx, sc, resolver, minute, counts,
			time.Duration(s.cfg.DNSTapNameDays)*24*time.Hour)
		return err
	})
	outcome := "counted"
	switch {
	case err != nil:
		outcome = "failed"
		s.log.Warn("resolver names not counted for discovery", "tenant_id", tenant, "error_class", resolverNameErrorClass(err))
	case !receipt.Counted:
		outcome = "repeated"
	case receipt.Left > 0 && left != nil:
		left.Add(uint64(receipt.Left))
	}
	if c := outcomes[outcome]; c != nil {
		c.Inc()
	}
}

// resolverNameErrorClass names a failed write without its text, which can
// carry a name.
func resolverNameErrorClass(err error) string {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "context"
	case errors.Is(err, tenancy.ErrNoTenant):
		return "tenant"
	case errors.Is(err, tenancy.ErrTenantWritesFenced), errors.Is(err, tenancy.ErrTenantQuarantined),
		errors.Is(err, tenancy.ErrProspectCollectionEnded):
		return "fenced"
	default:
		return "store"
	}
}

// discoverDNSObservations turns the names the tenant's bound resolvers
// answered most over the kept days into DNS observations (FX-48, F45).
func (s *Server) discoverDNSObservations(ctx context.Context, tenantID string) ([]author.Observation, error) {
	if s.pool == nil {
		return nil, nil
	}
	var names []store.ResolverDNSNameCount
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		names, err = store.ResolverDNSNames{}.Top(ctx, sc, discoverDNSLimit, discoverDNSMinLookups)
		return err
	})
	if err != nil {
		return nil, apierror.Unavailable("resolver-name discovery is temporarily unavailable").Wrap(err)
	}
	obs := make([]author.Observation, 0, len(names))
	for _, name := range names {
		if !discoverableDNSName(name.Domain) {
			continue
		}
		count := int(maxInt)
		if uint64(name.Lookups) <= maxInt {
			count = int(name.Lookups)
		}
		obs = append(obs, author.Observation{Target: name.Domain, Port: 53, Protocol: "udp", Kind: "dns", Count: count})
	}
	return obs, nil
}
