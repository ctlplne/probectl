// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Package usage is the core metering seam (S-T3, F53): tenant-tagged data
// paths call it as they already flow (results, flow batches, AI answers),
// plus a quota gate the resource-creation paths consult. The core default is
// inert; a licensed recorder durably commits or returns an error.
//
// The seam follows the tenancy.SetRouter pattern: core ships no-op defaults
// (community deployments meter nothing and allow everything); the ee/billing
// implementation is installed at the main.go attach seam when the license
// grants the metering feature. Metering derives from the streams already
// flowing — never a parallel pipeline (the S-T3 contract).
package usage

import (
	"context"
	"errors"
	"sync"
)

// Meter names recorded by core call sites. ee/billing owns aggregation; the
// names are core vocabulary so call sites and exports agree.
const (
	MeterResultsIngested = "results_ingested" // canonical results consumed (count)
	MeterIngestBytes     = "ingest_bytes"     // result payload bytes consumed
	MeterFlowEvents      = "flow_events"      // flow records landed in the flow store
	MeterAICalls         = "ai_calls"         // AI assistant questions answered
	// Gauges collected by the ee snapshot collector (not recorded here, but
	// part of the same vocabulary): "agents", "tests".
	MeterAgents = "agents"
	MeterTests  = "tests"
)

// Meters returns the canonical meter vocabulary in console/export order.
// Keeping the vocabulary in the inert core seam lets Admin → Editions explain
// an MSP license without constructing or importing the commercial collector.
func Meters() []string {
	return []string{
		MeterAgents, MeterTests, MeterResultsIngested, MeterIngestBytes,
		MeterFlowEvents, MeterAICalls,
	}
}

// Delta is one meter increment for a single, source-identified event.
type Delta struct {
	Meter string
	Value int64
}

var (
	ErrMissingTenant = errors.New("usage: counted event has no tenant")
	ErrMissingEvent  = errors.New("usage: counted event has no durable source identity")
	ErrInvalidDelta  = errors.New("usage: invalid counter delta")
)

// Recorder durably commits all deltas for one source event before returning.
// An implementation must deduplicate the same (tenant, eventID) across
// redelivery and process restart. An error must reach the caller so the source
// is not acknowledged as successfully counted (docs/guardrails.md G7-1).
type Recorder interface {
	RecordEvent(ctx context.Context, tenantID, eventID string, deltas []Delta) error
}

// QuotaChecker gates control-plane RESOURCE CREATION (tests, agents) against
// per-tenant quotas. Telemetry ingestion is NEVER quota-dropped here —
// fairness throttling of pooled ingest is S-T7's job, and observability
// must not silently lose data (the house doctrine).
type QuotaChecker interface {
	// AllowCreate returns nil when tenantID may create one more resource of
	// the given kind ("agents" | "tests"), or a descriptive error when the
	// tenant's quota is exhausted.
	AllowCreate(ctx context.Context, tenantID, resource string) error
}

type nopRecorder struct{}

func (nopRecorder) RecordEvent(context.Context, string, string, []Delta) error { return nil }

type allowAll struct{}

func (allowAll) AllowCreate(context.Context, string, string) error { return nil }

var (
	mu      sync.RWMutex
	rec     Recorder     = nopRecorder{}
	quotas  QuotaChecker = allowAll{}
	enabled bool
)

// SetRecorder installs the metering recorder (the ee attach seam). nil
// restores the no-op.
func SetRecorder(r Recorder) {
	mu.Lock()
	defer mu.Unlock()
	if r == nil {
		rec, enabled = nopRecorder{}, false
		return
	}
	rec, enabled = r, true
}

// SetQuotaChecker installs the quota gate (the ee attach seam). nil restores
// allow-all.
func SetQuotaChecker(q QuotaChecker) {
	mu.Lock()
	defer mu.Unlock()
	if q == nil {
		quotas = allowAll{}
		return
	}
	quotas = q
}

// RecordEvent commits a source event's counters as one idempotent unit. The
// community build is inert; an attached commercial recorder fails closed on
// missing tenant/identity or malformed deltas.
func RecordEvent(ctx context.Context, tenantID, eventID string, deltas ...Delta) error {
	mu.RLock()
	r, on := rec, enabled
	mu.RUnlock()
	if !on {
		return nil
	}
	if tenantID == "" {
		return ErrMissingTenant
	}
	if eventID == "" {
		return ErrMissingEvent
	}
	positive := make([]Delta, 0, len(deltas))
	for _, d := range deltas {
		if d.Meter == "" || d.Value < 0 {
			return ErrInvalidDelta
		}
		if d.Value > 0 {
			positive = append(positive, d)
		}
	}
	if len(positive) == 0 {
		return nil
	}
	return r.RecordEvent(ctx, tenantID, eventID, positive)
}

// AllowCreate consults the installed quota gate (allow-all by default).
func AllowCreate(ctx context.Context, tenantID, resource string) error {
	mu.RLock()
	q := quotas
	mu.RUnlock()
	return q.AllowCreate(ctx, tenantID, resource)
}
