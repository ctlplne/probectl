// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
	"github.com/ctlplne/probectl/internal/usage"
)

// Recorder is the licensed usage.Recorder implementation. Counted events are
// synchronously claimed and incremented in PostgreSQL; no process-local
// buffer or shutdown flush is part of the billing path (AUD-21).
type Recorder struct {
	store Store
	log   *slog.Logger
	now   func() time.Time
	// fence prevents an erasing tenant's accepted source from recreating usage.
	fence tenancy.WriterFence
}

type counterKey struct {
	tenant, meter string
	period        time.Time
}

// NewRecorder builds the durable recorder.
func NewRecorder(store Store, log *slog.Logger) *Recorder {
	if log == nil {
		log = slog.Default()
	}
	return &Recorder{store: store, log: log, now: time.Now}
}

// WithWriterFence guards each counted event with the tenant lifecycle fence.
func (r *Recorder) WithWriterFence(f tenancy.WriterFence) *Recorder {
	r.fence = f
	return r
}

// withClock overrides time (tests).
func (r *Recorder) withClock(now func() time.Time) *Recorder {
	r.now = now
	return r
}

// RecordEvent writes an authenticated source event and its meter deltas in one
// database transaction. It returns before the broker offset or HTTP answer is
// acknowledged, so a failure cannot silently drop a count. The event identity
// is stable across a retry or process restart; the store owns deduplication.
func (r *Recorder) RecordEvent(ctx context.Context, tenantID, eventID string, deltas []usage.Delta) error {
	if tenantID == "" || eventID == "" {
		return errors.New("billing: tenant and source event identity are required")
	}
	period := PeriodStart(r.now())
	rows := make([]CounterDelta, 0, len(deltas))
	for _, d := range deltas {
		if d.Meter == "" || d.Value < 0 {
			return errors.New("billing: invalid meter delta")
		}
		if d.Value > 0 {
			rows = append(rows, CounterDelta{TenantID: tenantID, Meter: d.Meter, Period: period, Delta: d.Value})
		}
	}
	if len(rows) == 0 {
		return nil
	}
	if r.fence == nil {
		return r.store.RecordEvent(ctx, tenantID, eventID, rows)
	}
	fenced, err := tenancy.PartitionedFencedWrite(ctx, r.fence, rows,
		func(d CounterDelta) string { return d.TenantID }, tenancy.ErrNoTenant,
		func(ctx context.Context, eligible []CounterDelta) error {
			return r.store.RecordEvent(ctx, tenantID, eventID, eligible)
		})
	for tenant := range fenced {
		r.log.Info("metering: refused usage for a tenant under erasure", "tenant_id", tenant)
	}
	return err
}
