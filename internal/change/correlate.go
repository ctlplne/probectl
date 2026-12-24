// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package change

import (
	"math"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Candidate is a change event scored as a possible cause of an incident.
type Candidate struct {
	Event  Event   `json:"event"`
	Score  float64 `json:"score"`  // 0..1 — higher is a more likely cause
	Reason string  `json:"reason"` // why it correlated (topology + recency)
}

// CorrelationSkew tolerates a change logged slightly AFTER an incident started
// (clock skew across sources — the S29 watch-out), so a near-simultaneous deploy
// still correlates. Storage prefilters must use this same upper bound.
const CorrelationSkew = 5 * time.Minute

// Candidates ranks recent changes as candidate causes for an incident at time
// `at` concerning target/prefix, considering only changes within `window` before
// the incident (plus a small skew grace). Scoring blends TOPOLOGY proximity
// (exact target > same host > IP-in-prefix > overlapping prefix) with TIME proximity (closer
// to the incident scores higher). A change that has neither a topology link to a
// targeted incident nor falls in the window is dropped — so the RCA is fed the
// few likely causes, not every change (avoid drowning in changes).
func Candidates(changes []Event, target, prefix string, at time.Time, window time.Duration) []Candidate {
	if window <= 0 {
		window = 24 * time.Hour
	}
	targeted := target != "" || prefix != ""

	out := make([]Candidate, 0, len(changes))
	for _, ev := range changes {
		if (ev.Config != nil && ev.Config.Binding != nil) || ev.Routing != nil {
			continue
		}
		dt := at.Sub(ev.OccurredAt) // >0 means the change preceded the incident
		if dt < -CorrelationSkew || dt > window {
			continue // outside the causal window
		}
		topo, why := topoScore(target, prefix, ev)
		if topo == 0 {
			if targeted {
				continue // the incident has a target but this change doesn't match it
			}
			why = "recent change" // no incident target → recency is the only signal
		}
		recency := timeScore(dt, window)
		score := 0.6*topo + 0.4*recency
		out = append(out, Candidate{Event: ev, Score: round2(score), Reason: why})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Event.OccurredAt.After(out[j].Event.OccurredAt) // newer first on ties
	})
	return out
}

// Relevant reports whether a change event is topologically related to a subject
// (target/prefix) — exposed for the RCA evidence source so it only feeds the model
// changes that concern the question's subject. An empty subject is not "relevant"
// here; the caller decides whether to include recent changes regardless of subject.
func Relevant(ev Event, target, prefix string) bool {
	score, _ := topoScore(target, prefix, ev)
	return score > 0
}

// topoScore scores topology proximity between an incident (target/prefix) and a
// change event, with a human-readable reason.
func topoScore(target, prefix string, ev Event) (float64, string) {
	if target != "" && ev.Target != "" && strings.EqualFold(target, ev.Target) {
		return 1.0, "same target " + ev.Target
	}
	if host, same := sameHost(target, ev.Target); same {
		return 0.9, "same host " + host
	}
	if ipInPrefix(ev.Target, prefix) {
		return 0.8, ev.Target + " ∈ " + prefix
	}
	if ipInPrefix(target, ev.Prefix) {
		return 0.8, target + " ∈ " + ev.Prefix
	}
	if prefixesOverlap(prefix, ev.Prefix) {
		return 0.7, "overlapping prefixes"
	}
	return 0, ""
}

// timeScore maps a change's lead time before the incident to 0..1 (a change at
// the incident time scores 1; one a full window earlier scores ~0).
func timeScore(dt, window time.Duration) float64 {
	if dt < 0 {
		dt = 0
	}
	r := 1.0 - float64(dt)/float64(window)
	return math.Max(0, math.Min(1, r))
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }

// --- address helpers (mirrors internal/incident; the change package stays pure) ---

// sameHost tells whether two targets are one host, and names it. A port parts them only
// when both have one: a deploy tool says shop.example.com, a web test shop.example.com:443.
func sameHost(a, b string) (string, bool) {
	hostA, portA := hostPort(a)
	hostB, portB := hostPort(b)
	return hostA, hostA != "" && hostA == hostB && (portA == "" || portB == "" || portA == portB)
}

// hostPort splits a target as people and tools write it: a web address, a host with a port,
// or a host.
func hostPort(target string) (host, port string) {
	host = strings.TrimSpace(target)
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil {
			return "", ""
		}
		host, port = u.Hostname(), u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
		}
	} else if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	return host, port
}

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

// CandidatesForIdentity attaches archive and owned-router changes only to an
// exact server-resolved device/context. Display names and addresses carry no join
// authority, including when another context reuses them.
func CandidatesForIdentity(changes []Event, target, prefix, contextID, deviceID string, at time.Time, window time.Duration) []Candidate {
	out := Candidates(changes, target, prefix, at, window)
	if contextID == "" || deviceID == "" {
		return out
	}
	if window <= 0 {
		window = 24 * time.Hour
	}
	for _, event := range changes {
		if event.Routing != nil {
			reference := event.Routing
			if reference.Validate() != nil || reference.ContextID != contextID || reference.RouterID != deviceID || (prefix != "" && !prefixesOverlap(prefix, event.Prefix)) {
				continue
			}
			dt := at.Sub(event.OccurredAt)
			if dt < -CorrelationSkew || dt > window {
				continue
			}
			out = append(out, Candidate{Event: event, Score: round2(0.6 + 0.4*timeScore(dt, window)), Reason: "same canonical router/context; observed " + reference.View + " " + reference.Action + "; no forwarding-state claim"})
			continue
		}
		if event.Config == nil || event.Config.Binding == nil {
			continue
		}
		binding := event.Config.Binding
		if binding.ContextID != contextID || binding.DeviceEntityID != deviceID {
			continue
		}
		dt := at.Sub(event.OccurredAt)
		if dt < -CorrelationSkew || dt > window {
			continue
		}
		out = append(out, Candidate{Event: event, Score: round2(0.6 + 0.4*timeScore(dt, window)), Reason: "same canonical device/context; operator archive, collection unattested"})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Event.OccurredAt.After(out[j].Event.OccurredAt)
	})
	return out
}
