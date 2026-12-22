// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package author

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/ctlplne/probectl/internal/testspec"
)

// Observation is one observed, potentially-monitorable endpoint — mined from the
// eBPF service map, flows, BGP-monitored prefixes, DNS, or incidents. Count
// weights ranking (how often / how strongly it was seen).
type Observation struct {
	Target   string
	Port     int
	Protocol string // "tcp" | "udp" | ""
	Kind     string // "service" | "flow" | "prefix" | "dns" | "incident"
	Count    int
}

// DiscoveryProposal is a suggested test pending human confirmation (never
// auto-applied).
type DiscoveryProposal struct {
	Spec      testspec.Spec `json:"spec"`
	Rationale string        `json:"rationale"`
	Score     int           `json:"score"`
	Source    string        `json:"source"`
}

// DiscoverOptions tune discovery. MinCount thresholds noise; Max caps the result.
type DiscoverOptions struct {
	MinCount int
	Max      int
}

func (o DiscoverOptions) withDefaults() DiscoverOptions {
	if o.MinCount <= 0 {
		o.MinCount = 2
	}
	if o.Max <= 0 {
		o.Max = 20
	}
	return o
}

// Discover ranks observations into monitoring proposals: it suggests a test type
// (by port/kind), thresholds low-signal observations (S26 watch-out: avoid
// noise), skips targets already covered by `existing` (a looked-up domain also
// when a test covers one of its names), scores + sorts, and caps the result,
// sharing the cap across sources when more remain. Every proposal is
// schema-valid.
func Discover(obs []Observation, existing []string, opts DiscoverOptions) []DiscoveryProposal {
	o := opts.withDefaults()
	covered := map[string]bool{}
	for _, e := range existing {
		covered[normalizeKey(e)] = true
	}
	coveredDomain := func(ob Observation, key string) bool {
		// A looked-up registered domain is covered by a test of any of its
		// names: a test of www.example.com already resolves example.com's zone.
		if ob.Kind != "dns" {
			return false
		}
		for host := range covered {
			if strings.HasSuffix(host, "."+key) {
				return true
			}
		}
		return false
	}

	out := []DiscoveryProposal{}
	seen := map[string]bool{}
	for _, ob := range obs {
		if ob.Count < o.MinCount {
			continue
		}
		spec, rationale, ok := suggest(ob)
		if !ok {
			continue
		}
		key := normalizeKey(spec.Target)
		if covered[key] || seen[key] || coveredDomain(ob, key) {
			continue
		}
		clean, err := testspec.Clean(spec)
		if err != nil {
			continue
		}
		seen[key] = true
		out = append(out, DiscoveryProposal{Spec: clean, Rationale: rationale, Score: score(ob), Source: ob.Kind})
	}

	sortProposals(out)
	if len(out) > o.Max {
		out = fairShare(out, o.Max)
	}
	return out
}

// sortProposals orders proposals by score, highest first, then by target.
func sortProposals(ps []DiscoveryProposal) {
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].Score != ps[j].Score {
			return ps[i].Score > ps[j].Score
		}
		return ps[i].Spec.Target < ps[j].Spec.Target
	})
}

// fairShare keeps max of the sorted proposals when there are more: each
// source in turn gives its best remaining proposal, so a source whose counts
// run in thousands (resolver lookups, flow records) cannot crowd out one
// whose counts are single sightings (incidents). The kept proposals stay in
// score order.
func fairShare(sorted []DiscoveryProposal, limit int) []DiscoveryProposal {
	var order []string
	bySource := map[string][]DiscoveryProposal{}
	for _, p := range sorted {
		if _, ok := bySource[p.Source]; !ok {
			order = append(order, p.Source)
		}
		bySource[p.Source] = append(bySource[p.Source], p)
	}
	kept := make([]DiscoveryProposal, 0, limit)
	for progressed := true; progressed && len(kept) < limit; {
		progressed = false
		for _, source := range order {
			if queue := bySource[source]; len(queue) > 0 && len(kept) < limit {
				kept = append(kept, queue[0])
				bySource[source] = queue[1:]
				progressed = true
			}
		}
	}
	sortProposals(kept)
	return kept
}

// suggest picks a test type for an observation and builds a candidate spec.
func suggest(ob Observation) (testspec.Spec, string, bool) {
	target := strings.TrimSpace(ob.Target)
	if target == "" || isCIDR(target) {
		// A bare prefix is BGP-monitored, not a synthetic-test target.
		return testspec.Spec{}, "", false
	}
	if ob.Kind == "incident" && !testspec.Addressable(target) {
		// An incident is also raised about a pair of hosts, a policy or a
		// service level. Those are labels; a test of one can only fail.
		return testspec.Spec{}, "", false
	}
	host := displayHost(target)
	if host == "" {
		return testspec.Spec{}, "", false
	}
	if ob.Port == 0 {
		ob.Port = targetPort(target)
	}

	var typ, tgt string
	switch {
	case strings.HasPrefix(strings.ToLower(target), "http"):
		typ, tgt = "http", target
	case ob.Port == 443:
		typ, tgt = "http", "https://"+host
	case ob.Port == 80:
		typ, tgt = "http", "http://"+host
	case ob.Port == 53:
		typ, tgt = "dns", host
	case ob.Port > 0:
		typ = "tcp"
		if strings.EqualFold(ob.Protocol, "udp") {
			typ = "udp"
		}
		tgt = hostPort(host, ob.Port)
	case isIP(host):
		typ, tgt = "icmp", host
	default:
		typ, tgt = "http", "https://"+host
	}

	name := truncate(host+" ("+strings.ToUpper(typ)+")", 200)
	rationale := fmt.Sprintf("Observed %d× on the %s plane with no monitoring test; suggest %s.", ob.Count, planeLabel(ob.Kind), typ)
	if ob.Kind == "dns" {
		rationale = fmt.Sprintf("Looked up %d× through your resolvers with no test covering it; suggest %s.", ob.Count, typ)
	}
	return testspec.Spec{Name: name, Type: typ, Target: tgt, Enabled: true}, rationale, true
}

// targetPort is the port a host:port target names, or 0.
func targetPort(target string) int {
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func score(ob Observation) int {
	s := ob.Count
	switch ob.Port {
	case 443, 80, 53:
		s += 2 // well-known service ports are higher-value monitoring targets
	}
	return s
}

func planeLabel(kind string) string {
	if kind == "" {
		return "telemetry"
	}
	return kind
}

// normalizeKey reduces a target to its host for dedup (scheme/port/path stripped),
// so a discovered "host:443" dedups against an existing "https://host".
func normalizeKey(t string) string { return strings.ToLower(displayHost(t)) }
