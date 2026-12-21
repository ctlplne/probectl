// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package dnstap

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/ctlplne/probectl/internal/l7redact"
)

// Lookup bounds (FX-48, F37). One client's share of a minute is enough for
// the DNS detectors (twenty distinct names, or thirty queries, judge a
// window); the minute's total keeps one submission within MaxLookupsWireBytes
// even with long names and IPv6 clients.
const (
	MaxLookupsPerClient = 64
	MaxLookupsPerMinute = 8192
	MaxLookupsWireBytes = 3 << 20
)

// ResolverLookup is one client lookup reduced on the resolver host (D-65):
// the client's address, only the registered domain of the question, and the
// detector features computed from the raw name, which never leaves the frame
// that carried it.
type ResolverLookup struct {
	Client   netip.Addr
	Domain   string
	At       time.Time
	Features l7redact.DNSFeatures
}

// reduceLookup reduces a selected client response to a lookup under key.
// ok is false when the frame carried no usable client or question.
func reduceLookup(o ResolverObservation, q clientQuestion, key []byte) (ResolverLookup, bool) {
	if !o.Selected || q.name == "" {
		return ResolverLookup{}, false
	}
	client, ok := netip.AddrFromSlice(q.client)
	if !ok {
		return ResolverLookup{}, false
	}
	domain, _ := l7redact.DNSName(q.name, true)
	if domain == "" || domain == l7redact.Placeholder {
		return ResolverLookup{}, false
	}
	features, ok := l7redact.ComputeDNSFeatures(q.name, key)
	if !ok {
		return ResolverLookup{}, false
	}
	return ResolverLookup{Client: client.Unmap(), Domain: domain, At: o.ObservedAt, Features: features}, true
}

// LookupMinute is one minute of a resolver's reduced client lookups, with the
// lookups the bounds left out counted.
type LookupMinute struct {
	From    time.Time
	Lookups []ResolverLookup
	Dropped uint32
}

type lookupMinute struct {
	lookups []ResolverLookup
	clients map[netip.Addr]int
	dropped uint32
}

// LookupCollector groups reduced lookups into the minute of their response
// time. A minute is published once a grace has passed after it ends; a lookup
// for a minute already published, or far outside the listener's clock, is
// left out (the pressure counters still count its frame).
type LookupCollector struct {
	mu        sync.Mutex
	grace     time.Duration
	minutes   map[time.Time]*lookupMinute
	published time.Time
}

// NewLookupCollector returns an empty collector with the publishing grace.
func NewLookupCollector(grace time.Duration) *LookupCollector {
	return &LookupCollector{grace: grace, minutes: map[time.Time]*lookupMinute{}}
}

// Observe adds one lookup observed at now.
func (c *LookupCollector) Observe(l ResolverLookup, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l.At.After(now.Add(c.grace)) || l.At.Before(now.Add(-liveClockSkew)) {
		return
	}
	from := l.At.UTC().Truncate(time.Minute)
	if !from.After(c.published) && !c.published.IsZero() {
		return
	}
	m := c.minutes[from]
	if m == nil {
		m = &lookupMinute{clients: map[netip.Addr]int{}}
		c.minutes[from] = m
	}
	if len(m.lookups) >= MaxLookupsPerMinute || m.clients[l.Client] >= MaxLookupsPerClient {
		m.dropped++
		return
	}
	m.clients[l.Client]++
	m.lookups = append(m.lookups, l)
}

// Close publishes, oldest first, every minute that ended at least the grace
// before now and held a lookup.
func (c *LookupCollector) Close(now time.Time) []LookupMinute {
	c.mu.Lock()
	defer c.mu.Unlock()
	var due []time.Time
	for from := range c.minutes {
		if !from.Add(time.Minute + c.grace).After(now) {
			due = append(due, from)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].Before(due[j]) })
	out := make([]LookupMinute, 0, len(due))
	for _, from := range due {
		m := c.minutes[from]
		delete(c.minutes, from)
		out = append(out, LookupMinute{From: from, Lookups: m.lookups, Dropped: m.dropped})
		if from.After(c.published) {
			c.published = from
		}
	}
	return out
}
