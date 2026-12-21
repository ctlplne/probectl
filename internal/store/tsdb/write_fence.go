// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tsdb

import (
	"context"

	"github.com/ctlplne/probectl/internal/tenancy"
)

type writeFencedWriter struct {
	next  Writer
	fence tenancy.WriterFence
}

// WithTenantWriteFence guards a tenant-owned TSDB mutation with the durable
// lifecycle lease. When the production batching writer is present, its inner
// backend is decorated so the lease spans the actual background flush even if
// a canceled caller returns before that shared mutation completes.
func WithTenantWriteFence(next Writer, fence tenancy.WriterFence) Writer {
	if next == nil {
		return nil
	}
	if HasTenantWriteFence(next) {
		return next
	}
	if batching, ok := next.(*BatchingWriter); ok {
		batching.w = WithTenantWriteFence(batching.w, fence)
		return batching
	}
	return &writeFencedWriter{next: next, fence: fence}
}

func (w *writeFencedWriter) Write(
	ctx context.Context,
	series []Series,
) error {
	if len(series) == 0 {
		return nil
	}
	if err := ValidateTenantSeries(series); err != nil {
		return err
	}
	return tenancy.FencedWrite(ctx, w.fence, series,
		func(s Series) string { return s.Labels[TenantLabel] }, ErrTenantRequired,
		func(ctx context.Context) error { return w.next.Write(ctx, series) })
}

// WritePartitioned fences a COALESCED multi-tenant batch per tenant: it stores
// every eligible tenant's series and returns a map of exactly the tenants whose
// series were rejected (keyed by tenant_id), so the batching writer can fail
// only the fenced tenants' callers and let the rest through. One tenant's
// lifecycle state never decides another tenant's write (docs/guardrails.md
// G7-1). The returned error is non-nil only for a batch-wide failure (malformed
// series, a backend write failure for the eligible series, or an unverifiable
// fence) — never because a co-batched tenant is fenced.
func (w *writeFencedWriter) WritePartitioned(
	ctx context.Context,
	series []Series,
) (map[string]error, error) {
	if len(series) == 0 {
		return nil, nil
	}
	if err := ValidateTenantSeries(series); err != nil {
		return nil, err
	}
	// A backend that writes per tenant (the residency-routed writer, FX-48
	// F34) reports which eligible tenants it could not store, so a TSDB that
	// is down fails only the tenants it holds.
	var unstored map[string]error
	fenced, err := tenancy.PartitionedFencedWrite(ctx, w.fence, series,
		func(s Series) string { return s.Labels[TenantLabel] }, ErrTenantRequired,
		func(ctx context.Context, eligible []Series) error {
			if len(eligible) == 0 {
				return nil
			}
			if pw, ok := w.next.(partitionedWriter); ok {
				var err error
				unstored, err = pw.WritePartitioned(ctx, eligible)
				return err
			}
			return w.next.Write(ctx, eligible)
		})
	if err != nil || len(unstored) == 0 {
		return fenced, err
	}
	if fenced == nil {
		fenced = make(map[string]error, len(unstored))
	}
	for tenant, cause := range unstored {
		fenced[tenant] = cause
	}
	return fenced, nil
}

// WritePerTenant writes a multi-tenant batch so each tenant's lifecycle fence
// decides only its own series: through a fenced writer, eligible tenants'
// series land and an erasing or erased tenant's are refused, named in the
// returned map. Any other writer takes the batch whole.
func WritePerTenant(ctx context.Context, w Writer, series []Series) (map[string]error, error) {
	if pw, ok := w.(partitionedWriter); ok {
		return pw.WritePartitioned(ctx, series)
	}
	return nil, w.Write(ctx, series)
}

// WriteGlobal preserves the explicit non-tenant self-metrics escape hatch.
// Global series are validated and forwarded without a tenant lifecycle lease;
// tenant-owned callers cannot enter this path because tenant_id is forbidden.
func (w *writeFencedWriter) WriteGlobal(
	ctx context.Context,
	series []Series,
) error {
	if len(series) == 0 {
		return nil
	}
	if err := ValidateGlobalSeries(series); err != nil {
		return err
	}
	return WriteGlobal(ctx, w.next, series)
}

func (w *writeFencedWriter) Close() error {
	return w.next.Close()
}

// UnderlyingWriter removes writer-fence and batching decorators so lifecycle,
// query, and backend-specific diagnostic code can retain their narrow optional
// capabilities without allowing tenant writes around the production seams.
func UnderlyingWriter(writer Writer) Writer {
	for {
		switch current := writer.(type) {
		case *writeFencedWriter:
			writer = current.next
		case *BatchingWriter:
			writer = current.w
		default:
			return writer
		}
	}
}

// HasTenantWriteFence reports whether this writer's tenant mutation path is
// protected by the durable lifecycle lease.
func HasTenantWriteFence(writer Writer) bool {
	for {
		switch current := writer.(type) {
		case *writeFencedWriter:
			return true
		case *BatchingWriter:
			writer = current.w
		default:
			return false
		}
	}
}
