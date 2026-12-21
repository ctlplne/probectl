// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"time"

	"github.com/ctlplne/probectl/internal/incident"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// Metric-source SLOs (FX-48, F42): an SLO whose indicator names counters in
// the tenant's own metric store is fed from that store, read tenant-forced
// like the SLO history restore and the metric alerts. The definition
// refresher reads each one at every new minute: the first read of a window
// backfills it without paging, later reads cover the minutes since the last
// read plus an overlap for samples that reach the store late.
const (
	// metricSLOOverlap is re-read at every pass; the engine replaces those
	// minutes, so a late sample is counted once, when it arrives.
	metricSLOOverlap = 10 * time.Minute
	// metricSLOLookback finds each counter's reading before a read's first
	// minute, so the first increase in range is counted.
	metricSLOLookback = 5 * time.Minute
	// metricSLOPoints bounds one backfill; a larger history keeps its newest
	// days, and the status says the window is still filling.
	metricSLOPoints = 5_000_000
	// metricSLOChunk is one store read. An application counter can have many
	// series, so a backfill reads an hour at a time under the same byte cap as
	// the history restore.
	metricSLOChunk = time.Hour
)

// MetricSLOReader returns the refresher's read for metric-source SLOs, or nil
// when there is no engine or no metric store to read. Burn signals go to the
// incident correlator like those of the synthetic SLOs.
func (s *Server) MetricSLOReader(correlator *incident.Correlator) func(context.Context, string, slo.SLO, time.Time, time.Time, bool) error {
	if s.sloEngine == nil || !s.sloHistoryReadable() {
		return nil
	}
	return func(ctx context.Context, tenant string, def slo.SLO, from, through time.Time, evaluate bool) error {
		minutes, err := s.readMetricSLOMinutes(ctx, tenant, def, from, through)
		if err != nil {
			return err
		}
		sigs, set := s.sloEngine.ObserveMetricMinutes(tenant, def, minutes, evaluate)
		if !evaluate && set > 0 {
			s.log.Info("slo: metric window read from the metric store", "tenant_id", tenant, "slo", def.Name, "minutes", set)
		}
		for _, sig := range sigs {
			if correlator != nil {
				if _, err := correlator.Ingest(ctx, sig); err != nil {
					s.log.Warn("slo: correlate burn signal failed", "tenant_id", tenant, "slo", def.Name, "error", err)
				}
			}
			s.log.Info("slo burn-rate signal raised", "tenant_id", sig.TenantID, "slo", sig.Attributes["slo.name"],
				"window", sig.Attributes["slo.window"], "burn", sig.Attributes["slo.burn_long"])
		}
		return nil
	}
}

// readMetricSLOMinutes reads one metric SLO's counters for [from, through),
// newest hour first, and turns them into minutes. A history over the points
// budget keeps its newest hours.
func (s *Server) readMetricSLOMinutes(ctx context.Context, tenant string, def slo.SLO, from, through time.Time) ([]slo.RestoredMinute, error) {
	ratio := def.Metric
	if ratio == nil || tenant == "" {
		return nil, nil
	}
	part := ratio.Good
	if ratio.CountsBad() {
		part = ratio.Bad
	}
	ctx, cancel := context.WithTimeout(tenancy.WithTenant(ctx, tenancy.ID(tenant)), sloRestoreTimeout)
	defer cancel()
	var minutes []slo.RestoredMinute
	points := 0
	for end := through; end.After(from); {
		start := end.Add(-metricSLOChunk)
		if start.Before(from) {
			start = from
		}
		parts, err := s.readMetricSLOSeries(ctx, tenant, part, start.Add(-metricSLOLookback), end)
		if err != nil {
			return nil, err
		}
		totals, err := s.readMetricSLOSeries(ctx, tenant, ratio.Total, start.Add(-metricSLOLookback), end)
		if err != nil {
			return nil, err
		}
		if points += countSLOPoints(parts) + countSLOPoints(totals); points > metricSLOPoints {
			s.log.Warn("slo: metric history exceeds the read budget; the newest hours are read", "tenant_id", tenant, "slo", def.Name)
			break
		}
		minutes = append(slo.CounterMinutes(parts, ratio.CountsBad(), totals, start, end), minutes...)
		end = start
	}
	return minutes, nil
}

// readMetricSLOSeries reads one selector's raw samples in (after, through],
// tenant-forced at the store. The store is read by the metric name and the
// selector's exact matchers; the full selector, regex and negative matchers
// included, then picks the series.
func (s *Server) readMetricSLOSeries(ctx context.Context, tenant string, sel promapi.Selector, after, through time.Time) ([]promapi.ResultSeries, error) {
	full := promapi.ForceTenant(sel, tenant)
	exact := promapi.Selector{Metric: full.Metric}
	match := map[string]string{}
	for _, m := range full.Matchers {
		if m.Op == "=" {
			exact.Matchers = append(exact.Matchers, m)
			match[m.Name] = m.Value
		}
	}
	if memory, ok := s.tsdbWriter.(*tsdb.Memory); ok {
		points, err := memory.ReadTenantMetricSamples(ctx, tenant, full.Metric, match, after.UnixMilli(), through.UnixMilli(), sloRestoreChunkBytes)
		if err != nil || len(points) == 0 {
			return nil, err
		}
		return promapi.Range(points, full, after.Add(time.Millisecond), through, len(points))
	}
	if s.promUpstream == nil {
		return nil, errSLOHistoryUnavailable
	}
	series, err := s.promUpstream.ReadRawSamples(ctx, exact, after, through, sloRestoreChunkBytes)
	if err != nil {
		return nil, err
	}
	kept := series[:0]
	for _, one := range series {
		labels := map[string]string{promapi.TenantLabel: tenant}
		for name, value := range one.Labels {
			labels[name] = value
		}
		if full.Matches(one.Metric, labels) {
			kept = append(kept, one)
		}
	}
	return kept, nil
}
