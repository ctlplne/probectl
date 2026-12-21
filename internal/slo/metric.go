// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/promapi"
)

// Metric-source SLIs (FX-48, F42). An indicator can read counters the tenant
// keeps in probectl's metric store, written by its own remote-write or OTLP
// senders, instead of synthetic results: a request counter for good or bad
// events over a counter for all of them. Every read is tenant-forced at the
// store, the way the metric alerts read, so a document can only ever count
// its own tenant's series.

// metricSourceType is OpenSLO's Prometheus source. probectl reads it from the
// deployment's own metric store, never from an address in the document.
const metricSourceType = "prometheus"

// maxMetricQueryBytes bounds one indicator query.
const maxMetricQueryBytes = 1024

// MetricRatio is a metric-source SLI: counters selected by strict series
// selectors. Exactly one of Good or Bad is set; the other is the zero value.
type MetricRatio struct {
	Good, Bad, Total promapi.Selector
}

// CountsBad reports whether the ratio counts bad events over total.
func (m *MetricRatio) CountsBad() bool {
	return m != nil && m.Bad.Metric != ""
}

// String is the canonical form of the ratio's selectors, "" for no ratio.
func (m *MetricRatio) String() string {
	if m == nil {
		return ""
	}
	part := "good=" + m.Good.String()
	if m.CountsBad() {
		part = "bad=" + m.Bad.String()
	}
	return part + " total=" + m.Total.String()
}

func parseMetricRatio(name string, rm *RatioMetric) (*MetricRatio, error) {
	if rm.Counter == nil || !*rm.Counter {
		return nil, fmt.Errorf("slo %s: a prometheus indicator reads counters; set ratioMetric.counter: true", name)
	}
	if (rm.Good == nil) == (rm.Bad == nil) {
		return nil, fmt.Errorf("slo %s: a prometheus indicator names exactly one of good or bad, and total", name)
	}
	total, err := metricSelector(name, "total", rm.Total.MetricSource)
	if err != nil {
		return nil, err
	}
	out := &MetricRatio{Total: total}
	if rm.Good != nil {
		out.Good, err = metricSelector(name, "good", rm.Good.MetricSource)
	} else {
		out.Bad, err = metricSelector(name, "bad", rm.Bad.MetricSource)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// metricSelector parses one source's query: a strict series selector with an
// exact metric name and no tenant label (every read is the tenant's own).
func metricSelector(name, role string, src MetricSource) (promapi.Selector, error) {
	if !strings.EqualFold(src.Type, metricSourceType) {
		return promapi.Selector{}, fmt.Errorf("slo %s: %s and total must both be prometheus metric sources", name, role)
	}
	query := src.Spec["query"]
	if len(src.Spec) != 1 || strings.TrimSpace(query) == "" {
		return promapi.Selector{}, fmt.Errorf("slo %s: %s.metricSource.spec takes exactly one key, query", name, role)
	}
	if len(query) > maxMetricQueryBytes {
		return promapi.Selector{}, fmt.Errorf("slo %s: %s query is longer than %d bytes", name, role, maxMetricQueryBytes)
	}
	sel, err := promapi.ParseSelector(query)
	if err != nil {
		return promapi.Selector{}, fmt.Errorf("slo %s: %s query must be one series selector such as http_requests_total{service=\"checkout\"} (%v)", name, role, err)
	}
	if !promapi.ValidMetricName(sel.Metric) {
		return promapi.Selector{}, fmt.Errorf("slo %s: %s query must name its metric", name, role)
	}
	for _, m := range sel.Matchers {
		if m.Name == promapi.TenantLabel || m.Name == "__name__" {
			return promapi.Selector{}, fmt.Errorf("slo %s: %s query must not match %s; every read is your own tenant's", name, role, m.Name)
		}
	}
	return sel, nil
}

// CounterMinutes turns one metric SLO's counter series into minutes in
// [from, through). A counter's increase is credited to the minute of the
// sample that shows it; a drop is a reset, counted from zero. Fractions and a
// part (good or bad) ahead of its total carry into the next minute, so the
// window's sums stay exact when scrapes straddle a minute. Series must hold
// their samples in time order, including one just before from, so the first
// increase in range counts.
func CounterMinutes(part []promapi.ResultSeries, countsBad bool, total []promapi.ResultSeries, from, through time.Time) []RestoredMinute {
	parts, totals := counterIncreases(part, from, through), counterIncreases(total, from, through)
	keys := make([]int64, 0, len(totals)+len(parts))
	for key := range totals {
		keys = append(keys, key)
	}
	for key := range parts {
		if _, ok := totals[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	var partCarry, totalCarry float64
	out := make([]RestoredMinute, 0, len(keys))
	for _, key := range keys {
		all := math.Floor(totals[key] + totalCarry)
		totalCarry += totals[key] - all
		some := math.Min(math.Floor(parts[key]+partCarry), all)
		partCarry += parts[key] - some
		if all <= 0 {
			continue
		}
		good := some
		if countsBad {
			good = all - some
		}
		out = append(out, RestoredMinute{Minute: time.Unix(key, 0).UTC(), Good: uint64(good), Total: uint64(all)})
	}
	return out
}

// counterIncreases sums each minute's counter increases across series.
func counterIncreases(series []promapi.ResultSeries, from, through time.Time) map[int64]float64 {
	out := map[int64]float64{}
	lo, hi := from.UnixMilli(), through.UnixMilli()
	for _, one := range series {
		previous, seen := 0.0, false
		for _, point := range one.Points {
			if math.IsNaN(point.Value) || math.IsInf(point.Value, 0) || point.Value < 0 {
				continue // not a counter reading
			}
			if seen && point.TimeMillis >= lo && point.TimeMillis < hi {
				increase := point.Value - previous
				if increase < 0 {
					increase = point.Value // a reset counts from zero
				}
				out[time.UnixMilli(point.TimeMillis).UTC().Truncate(time.Minute).Unix()] += increase
			}
			previous, seen = point.Value, true
		}
	}
	return out
}
