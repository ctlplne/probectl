// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

// See ee/doc.go for the boundary rules every ee/ file observes.

// Package billing is per-tenant metering, usage and billing export (S-T3,
// F53), unlocked by the metering license feature. It meters the tenant-tagged
// streams ALREADY flowing (results, flow batches, AI calls — via the core
// internal/usage seam) plus periodic snapshots (agents, tests — counted
// per-tenant INSIDE each tenant's own scope, so there is no cross-tenant read
// path and pooled/siloed tenants are counted identically, never doubly).
//
// It deliberately does NOT build an invoicing engine: usage exports to the
// MSP's existing billing/PSA system as documented CSV / JSON-Lines (the
// ratified first export target — generic, vendor-neutral).
package billing

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/usage"
)

// Meter kinds.
const (
	KindCounter = "counter" // monotonic within a period (summed on rollup)
	KindGauge   = "gauge"   // point-in-time snapshot (peak on rollup)
)

// MeterUnit is the export unit for a meter.
func MeterUnit(meter string) string {
	if meter == usage.MeterIngestBytes {
		return "bytes"
	}
	return "count"
}

// Meters is the canonical meter set (export completeness + console order).
func Meters() []string {
	return usage.Meters()
}

// Period is the metering bucket: hourly, UTC. Hour granularity keeps records
// small enough to query for months while letting day/month rollups stay exact.
const Period = time.Hour

// PeriodStart truncates t to its bucket.
func PeriodStart(t time.Time) time.Time { return t.UTC().Truncate(Period) }

// UsageRecord is one aggregated usage row — the MeteringRecord contract.
type UsageRecord struct {
	TenantID    string    `json:"tenant_id"`
	TenantSlug  string    `json:"tenant_slug"`
	Meter       string    `json:"meter"`
	Kind        string    `json:"kind"`
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	Value       int64     `json:"value"`
	Unit        string    `json:"unit"`
	// Quota / OverQuota annotate the agents and tests meters with the tenant's
	// cap on the usage surface (DPR-081): a provider operator sees "12 of 5"
	// instead of a bare gauge next to a quota on another page. nil = unlimited.
	Quota     *int64 `json:"quota,omitempty"`
	OverQuota bool   `json:"over_quota,omitempty"`
}

// Quota is a tenant's creation limits. nil fields = unlimited.
type Quota struct {
	TenantID  string `json:"tenant_id"`
	MaxAgents *int   `json:"max_agents"`
	MaxTests  *int   `json:"max_tests"`
	UpdatedBy string `json:"updated_by,omitempty"`
}

// Store persists usage records and quotas.
type Store interface {
	// RecordEvent commits a source claim and all of its counter increments in
	// one transaction. A duplicate (tenant, eventID) is a no-op across restarts.
	RecordEvent(ctx context.Context, tenantID, eventID string, deltas []CounterDelta) error
	// AddCounters supports direct backfill batches into (tenant, meter, period)
	// counter rows. Live counted events use the durable event journal. When
	// the deltas carry a non-empty BatchID the call is IDEMPOTENT on that id:
	// a batch that already landed durably is a no-op, so a commit-then-client-
	// error retry re-applies nothing (AUD-21 — counts are never doubled). An
	// empty BatchID keeps the plain additive behavior (direct callers/backfills).
	AddCounters(ctx context.Context, deltas []CounterDelta) error
	// SetGauge upserts a gauge snapshot for (tenant, meter, period).
	SetGauge(ctx context.Context, tenantID, meter string, period time.Time, value int64) error
	// Query returns records overlapping [from, to), optionally one tenant.
	Query(ctx context.Context, from, to time.Time, tenantID string) ([]UsageRecord, error)
	// QuotaFor returns the tenant's quota (zero-value = unlimited).
	QuotaFor(ctx context.Context, tenantID string) (Quota, error)
	// SetQuota upserts a tenant's quota.
	SetQuota(ctx context.Context, q Quota) error
}

// CounterDelta is one flush increment.
type CounterDelta struct {
	TenantID string
	Meter    string
	Period   time.Time
	Delta    int64
	// BatchID ties every delta in a direct backfill batch to a single
	// idempotency key. A retry of a batch the store already applied carries
	// the SAME id, so the store dedups it (AUD-21). Empty = no idempotency key.
	BatchID string
}

// batchIDOf returns the shared idempotency key of a flush batch (every delta in
// a batch carries the same id; empty = no key).
func batchIDOf(deltas []CounterDelta) string {
	if len(deltas) == 0 {
		return ""
	}
	return deltas[0].BatchID
}

// Rollup granularities for queries/exports.
const (
	RollupHour = "hour" // as stored
	RollupDay  = "day"  // counters summed, gauges peak
)

// Rollup aggregates hourly records to the requested granularity. Counters
// SUM (exact — hourly buckets partition the day); gauges take the PEAK
// (the fair billing snapshot for capacity-shaped meters).
func Rollup(records []UsageRecord, granularity string) []UsageRecord {
	if granularity != RollupDay {
		return records
	}
	type key struct {
		tenant, meter string
		day           time.Time
	}
	agg := map[key]*UsageRecord{}
	var order []key
	for _, r := range records {
		day := r.PeriodStart.UTC().Truncate(24 * time.Hour)
		k := key{r.TenantID, r.Meter, day}
		cur, ok := agg[k]
		if !ok {
			cp := r
			cp.PeriodStart, cp.PeriodEnd = day, day.Add(24*time.Hour)
			agg[k] = &cp
			order = append(order, k)
			continue
		}
		if r.Kind == KindGauge {
			if r.Value > cur.Value {
				cur.Value = r.Value
			}
		} else {
			cur.Value += r.Value
		}
	}
	out := make([]UsageRecord, 0, len(order))
	for _, k := range order {
		out = append(out, *agg[k])
	}
	return out
}
