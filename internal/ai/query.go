// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package ai

import "time"

// Domain identifies which store a query targets.
type Domain string

const (
	DomainMetrics  Domain = "metrics"  // Prometheus / VictoriaMetrics (S6 TSDB)
	DomainEvents   Domain = "events"   // ClickHouse (flows / threat / change / bgp)
	DomainEntities Domain = "entities" // Postgres (tests / agents / incidents)
	DomainTopology Domain = "topology" // the topology graph (S30)
)

// allDomains is the fixed fan-out order for a correlation.
var allDomains = []Domain{DomainMetrics, DomainEvents, DomainEntities, DomainTopology}

// TimeRange bounds a query. At is the topology snapshot instant (zero => latest).
type TimeRange struct {
	Start time.Time
	End   time.Time
	At    time.Time
	// changeStart is an internal incident-RCA lookback. Only the change-event
	// source reads it; metrics, flow, entities, and topology keep Start.
	changeStart time.Time
}

// WithChangeStart extends only the change-event lookback for a trusted
// incident investigation. It is not a JSON field clients can set.
func (r TimeRange) WithChangeStart(start time.Time) TimeRange {
	r.changeStart = start.UTC()
	return r
}

// ChangeStart returns the source-specific start, or the ordinary range start.
func (r TimeRange) ChangeStart() time.Time {
	if !r.changeStart.IsZero() {
		return r.changeStart
	}
	return r.Start
}

// Query is a typed, store-agnostic query. There is deliberately NO tenant field:
// the tenant comes from the authenticated principal, so a query is incapable of
// crossing tenants by construction (the S23 security boundary).
type Query struct {
	Domain   Domain
	Selector map[string]string // domain filters (metric name, event type, node id, …)
	Range    TimeRange
	Limit    int

	// Topology (DomainTopology) traversal: From+To for a path, or NodeID for neighbors.
	From   string
	To     string
	NodeID string
}
