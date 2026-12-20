// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// SLO history restore (FX-48, F42): after a restart, or when a tenant creates
// or edits an SLO, the engine's window is rebuilt from the
// probectl_probe_success samples the pipeline wrote for each result, read back
// through the tenant-forced metric reader the seasonal alerts use.
const (
	sloRestoreChunk      = 24 * time.Hour
	sloRestoreChunkBytes = 16 << 20
	// sloRestorePoints bounds one SLO's read (a month of one-minute results
	// from about a hundred agents); a larger history is left to live counting.
	sloRestorePoints  = 5_000_000
	sloRestoreTimeout = 2 * time.Minute
)

var errSLOHistoryUnavailable = errors.New("slo: no metric store to restore history from")

// RestoreSLO rebuilds one of tenant's SLO windows from the metric store and
// returns how many minutes it restored. An SLO the store cannot read exactly (a
// wildcard target), or a deployment with no metric store to read, keeps live
// counting only. An error means the store could not be read; the caller tries
// again. A history larger than the read allows keeps its newest days whole.
func (s *Server) RestoreSLO(ctx context.Context, tenant string, def slo.SLO) (int, error) {
	match, ok := sloHistoryMatch(def)
	if s.sloEngine == nil || tenant == "" || !ok || !s.sloHistoryReadable() {
		return 0, nil
	}
	from, before, ok := s.sloEngine.RestoreWindow(tenant, def.Name)
	if !ok {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(tenancy.WithTenant(ctx, tenancy.ID(tenant)), sloRestoreTimeout)
	defer cancel()
	byMinute := map[int64]*slo.RestoredMinute{}
	points := 0
	for through := before.Add(-time.Millisecond); through.After(from); {
		chunk := through.Add(-sloRestoreChunk)
		if chunk.Before(from) {
			chunk = from
		}
		series, err := s.readSLOSamples(ctx, tenant, match, chunk, through)
		if err != nil {
			return 0, err
		}
		if points += countSLOPoints(series); points > sloRestorePoints {
			s.log.Warn("slo: history exceeds the restore budget; the newest days are restored", "tenant_id", tenant, "slo", def.Name)
			break
		}
		addSLOMinutes(byMinute, series)
		through = chunk
	}
	minutes := make([]slo.RestoredMinute, 0, len(byMinute))
	for _, m := range byMinute {
		minutes = append(minutes, *m)
	}
	sort.Slice(minutes, func(i, j int) bool { return minutes[i].Minute.Before(minutes[j].Minute) })
	restored := s.sloEngine.Restore(tenant, def, before, minutes)
	if restored > 0 {
		s.log.Info("slo: window restored from the metric store", "tenant_id", tenant, "slo", def.Name, "minutes", restored)
	}
	return restored, nil
}

// sloHistoryReadable reports whether a metric store can be read back.
func (s *Server) sloHistoryReadable() bool {
	_, memory := s.tsdbWriter.(*tsdb.Memory)
	return memory || s.promUpstream != nil
}

func countSLOPoints(series []promapi.ResultSeries) int {
	n := 0
	for _, one := range series {
		n += len(one.Points)
	}
	return n
}

// addSLOMinutes counts each sample into its minute: every sample is a
// result, a value of 1 a good one.
func addSLOMinutes(byMinute map[int64]*slo.RestoredMinute, series []promapi.ResultSeries) {
	for _, one := range series {
		for _, point := range one.Points {
			minute := time.UnixMilli(point.TimeMillis).UTC().Truncate(time.Minute)
			m := byMinute[minute.Unix()]
			if m == nil {
				m = &slo.RestoredMinute{Minute: minute}
				byMinute[minute.Unix()] = m
			}
			m.Total++
			if point.Value == 1 {
				m.Good++
			}
		}
	}
}

// sloHistoryMatch maps an SLO's selector onto exact labels of the probe
// success series: canary_type, test_id and server_address, the host the SLO
// consumer matches a target against. A wildcard target has no exact label.
func sloHistoryMatch(def slo.SLO) (map[string]string, bool) {
	if strings.HasSuffix(def.Target, "*") {
		return nil, false
	}
	match := map[string]string{}
	if def.CanaryType != "" {
		match["canary_type"] = def.CanaryType
	}
	if def.TestID != "" {
		match["test_id"] = def.TestID
	}
	if def.Target != "" {
		match["server_address"] = def.Target
	}
	return match, def.TestID != "" || def.Target != ""
}

// readSLOSamples reads one tenant's raw probe success samples in
// (after, through], tenant-forced at the store like the seasonal alert reads.
func (s *Server) readSLOSamples(ctx context.Context, tenant string, match map[string]string, after, through time.Time) ([]promapi.ResultSeries, error) {
	selector := promapi.Selector{Metric: alert.ProbeSuccessMetric}
	for key, value := range match {
		selector.Matchers = append(selector.Matchers, promapi.Matcher{Name: key, Op: "=", Value: value})
	}
	selector = promapi.ForceTenant(selector, tenant)
	if memory, ok := s.tsdbWriter.(*tsdb.Memory); ok {
		points, err := memory.ReadTenantMetricSamples(ctx, tenant, selector.Metric, match, after.UnixMilli(), through.UnixMilli(), sloRestoreChunkBytes)
		if err != nil || len(points) == 0 {
			return nil, err
		}
		return promapi.Range(points, selector, after.Add(time.Millisecond), through, len(points))
	}
	if s.promUpstream == nil {
		return nil, errSLOHistoryUnavailable
	}
	return s.promUpstream.ReadRawSamples(ctx, selector, after, through, sloRestoreChunkBytes)
}
