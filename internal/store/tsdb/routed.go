// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package tsdb

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"
	"time"
)

// Residency routing (FX-48, F34). A deployment can run several TSDBs: its
// default one and one per residency plane. Routed wraps the default writer;
// once a TenantRouter is installed (the silo attach seam does it), each
// tenant's series are written to, queried from and erased from the TSDB its
// residency names. Global self-metrics stay on the default TSDB. With no
// router installed the routed writer behaves as the default writer.

// TenantRouter places one tenant's series.
type TenantRouter interface {
	// WriterFor returns the writer that holds tenantID's series, nil for the
	// default writer, or an error to refuse (fail closed).
	WriterFor(ctx context.Context, tenantID string) (Writer, error)
	// Writers names, by residency plane, the writers besides the default
	// that closing, statistics and erasure must also cover.
	Writers() map[string]Writer
}

type tenantRouterBox struct{ r TenantRouter }

var tenantRouter atomic.Pointer[tenantRouterBox]

// SetTenantRouter installs r for every routed writer (nil removes it).
func SetTenantRouter(r TenantRouter) {
	if r == nil {
		tenantRouter.Store(nil)
		return
	}
	tenantRouter.Store(&tenantRouterBox{r: r})
}

func currentTenantRouter() TenantRouter {
	if box := tenantRouter.Load(); box != nil {
		return box.r
	}
	return nil
}

// ErrQueryUnsupported means the TSDB that holds a query's tenant cannot answer
// PromQL.
var ErrQueryUnsupported = errors.New("tsdb: the tenant's TSDB does not answer PromQL queries")

type routedWriter struct{ def Writer }

// Routed returns a writer that places each tenant's series through the
// installed TenantRouter and every global series on def.
func Routed(def Writer) Writer { return &routedWriter{def: def} }

// target resolves the writer that holds tenant's series.
func (w *routedWriter) target(ctx context.Context, tenant string) (Writer, error) {
	router := currentTenantRouter()
	if router == nil {
		return w.def, nil
	}
	target, err := router.WriterFor(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if target == nil {
		return w.def, nil
	}
	return target, nil
}

// namedWriter is one of the TSDBs a routed writer spans; plane is "" for the
// default TSDB.
type namedWriter struct {
	plane  string
	writer Writer
}

func (n namedWriter) label(err error) error {
	if err == nil || n.plane == "" {
		return err
	}
	return fmt.Errorf("plane %s tsdb: %w", n.plane, err)
}

// all lists the default writer, then each plane's writer by plane name, each
// once.
func (w *routedWriter) all() []namedWriter {
	out := []namedWriter{{writer: w.def}}
	router := currentTenantRouter()
	if router == nil {
		return out
	}
	writers := router.Writers()
	planes := make([]string, 0, len(writers))
	for plane := range writers {
		planes = append(planes, plane)
	}
	sort.Strings(planes)
	for _, plane := range planes {
		candidate := writers[plane]
		if candidate == nil {
			continue
		}
		seen := false
		for _, n := range out {
			seen = seen || n.writer == candidate
		}
		if !seen {
			out = append(out, namedWriter{plane: plane, writer: candidate})
		}
	}
	return out
}

// named finds target among the spanned writers, for error labels.
func (w *routedWriter) named(target Writer) namedWriter {
	for _, n := range w.all() {
		if n.writer == target {
			return n
		}
	}
	return namedWriter{writer: target}
}

// Write writes each tenant's series to its TSDB. Every TSDB that can be
// reached is written; the error names the tenants whose series did not land.
func (w *routedWriter) Write(ctx context.Context, series []Series) error {
	failed, err := w.WritePartitioned(ctx, series)
	if err != nil || len(failed) == 0 {
		return err
	}
	tenants := make([]string, 0, len(failed))
	for tenant := range failed {
		tenants = append(tenants, tenant)
	}
	sort.Strings(tenants)
	errs := make([]error, 0, len(tenants))
	for _, tenant := range tenants {
		errs = append(errs, fmt.Errorf("tenant %s: %w", tenant, failed[tenant]))
	}
	return errors.Join(errs...)
}

// WritePartitioned writes a multi-tenant batch so one TSDB's failure, or one
// tenant's refused residency, fails only the tenants it holds: they are
// returned by tenant_id, and every other tenant's series land. The error is
// non-nil only for a malformed batch.
func (w *routedWriter) WritePartitioned(ctx context.Context, series []Series) (map[string]error, error) {
	if len(series) == 0 {
		return nil, nil
	}
	if err := ValidateTenantSeries(series); err != nil {
		return nil, err
	}
	type group struct {
		target  Writer
		series  []Series
		tenants map[string]struct{}
	}
	var groups []*group
	failed := map[string]error{}
	resolved := map[string]*group{}
	for _, s := range series {
		tenant := s.Labels[TenantLabel]
		if _, refused := failed[tenant]; refused {
			continue
		}
		g, ok := resolved[tenant]
		if !ok {
			target, err := w.target(ctx, tenant)
			if err != nil {
				failed[tenant] = err
				continue
			}
			for _, existing := range groups {
				if existing.target == target {
					g = existing
				}
			}
			if g == nil {
				g = &group{target: target, tenants: map[string]struct{}{}}
				groups = append(groups, g)
			}
			resolved[tenant] = g
		}
		g.series = append(g.series, s)
		g.tenants[tenant] = struct{}{}
	}
	for _, g := range groups {
		if err := g.target.Write(ctx, g.series); err != nil {
			err = w.named(g.target).label(err)
			for tenant := range g.tenants {
				failed[tenant] = err
			}
		}
	}
	if len(failed) == 0 {
		return nil, nil
	}
	return failed, nil
}

// WriteGlobal keeps the deployment's own metrics on the default TSDB.
func (w *routedWriter) WriteGlobal(ctx context.Context, series []Series) error {
	return WriteGlobal(ctx, w.def, series)
}

// Close closes every TSDB writer.
func (w *routedWriter) Close() error {
	var errs []error
	for _, n := range w.all() {
		errs = append(errs, n.label(n.writer.Close()))
	}
	return errors.Join(errs...)
}

// querier resolves the TSDB that answers promql: the one holding the single
// tenant it is pinned to, or the default TSDB for a query that names none.
func (w *routedWriter) querier(ctx context.Context, promql string) (Writer, error) {
	tenant, pinned, err := queryTenant(promql)
	if err != nil {
		return nil, err
	}
	if !pinned {
		return w.def, nil
	}
	return w.target(ctx, tenant)
}

// InstantVector answers from the TSDB that holds the query's tenant.
func (w *routedWriter) InstantVector(ctx context.Context, promql string) ([]LabeledSample, error) {
	target, err := w.querier(ctx, promql)
	if err != nil {
		return nil, err
	}
	q, ok := target.(interface {
		InstantVector(context.Context, string) ([]LabeledSample, error)
	})
	if !ok {
		return nil, ErrQueryUnsupported
	}
	samples, err := q.InstantVector(ctx, promql)
	return samples, w.named(target).label(err)
}

// InstantVectorAt answers a pinned-time query from the TSDB that holds the
// query's tenant.
func (w *routedWriter) InstantVectorAt(ctx context.Context, promql string, at time.Time, maxBytes int64) ([]LabeledSample, error) {
	target, err := w.querier(ctx, promql)
	if err != nil {
		return nil, err
	}
	q, ok := target.(interface {
		InstantVectorAt(context.Context, string, time.Time, int64) ([]LabeledSample, error)
	})
	if !ok {
		return nil, ErrQueryUnsupported
	}
	samples, err := q.InstantVectorAt(ctx, promql, at, maxBytes)
	return samples, w.named(target).label(err)
}

// Count answers a scalar query from the TSDB that holds the query's tenant.
func (w *routedWriter) Count(ctx context.Context, promql string) (float64, error) {
	target, err := w.querier(ctx, promql)
	if err != nil {
		return 0, err
	}
	q, ok := target.(interface {
		Count(context.Context, string) (float64, error)
	})
	if !ok {
		return 0, ErrQueryUnsupported
	}
	value, err := q.Count(ctx, promql)
	return value, w.named(target).label(err)
}

// DeleteTenant erases the tenant's series from every TSDB, its plane's and
// the default one, which holds anything written before the tenant was
// pinned; each TSDB verifies zero series remain.
func (w *routedWriter) DeleteTenant(ctx context.Context, tenantID string) (int, error) {
	var total int
	var errs []error
	for _, n := range w.all() {
		deleter, ok := n.writer.(interface {
			DeleteTenant(context.Context, string) (int, error)
		})
		if !ok {
			continue
		}
		count, err := deleter.DeleteTenant(ctx, tenantID)
		total += count
		errs = append(errs, n.label(err))
	}
	return total, errors.Join(errs...)
}

// RejectedPermanent sums the samples every TSDB permanently rejected.
func (w *routedWriter) RejectedPermanent() uint64 {
	var total uint64
	for _, n := range w.all() {
		if reporter, ok := n.writer.(interface{ RejectedPermanent() uint64 }); ok {
			total += reporter.RejectedPermanent()
		}
	}
	return total
}
