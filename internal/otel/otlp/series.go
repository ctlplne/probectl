// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package otlp

import (
	"sort"
	"strings"
	"time"

	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
)

// ProbeMetricPrefix begins the name of every metric that a probe result has in the metrics
// store.
const ProbeMetricPrefix = "probectl_probe_"

// ProbePoint is one stored value.
type ProbePoint struct {
	At    time.Time
	Value float64
}

// ProbeSeries is one stored measurement of a probe over time.
type ProbeSeries struct {
	Metric     string            // as stored, such as probectl_probe_success
	Attributes map[string]string // the resource it is about
	Points     []ProbePoint
}

// MetricsForSeries writes stored measurements as MetricsForResult writes fresh ones: the
// same names, units and attributes, one resource for each probe.
func MetricsForSeries(series []ProbeSeries) *colmetricspb.ExportMetricsServiceRequest {
	resources := map[string]*metricspb.ResourceMetrics{}
	req := &colmetricspb.ExportMetricsServiceRequest{}
	for _, s := range series {
		keys := make([]string, 0, len(s.Attributes))
		for name, value := range s.Attributes {
			keys = append(keys, name+"\x00"+value)
		}
		sort.Strings(keys)
		key := strings.Join(keys, "\x01")
		if resources[key] == nil {
			resources[key] = resourceMetrics(s.Attributes)
			req.ResourceMetrics = append(req.ResourceMetrics, resources[key])
		}
		name, unit, scale := "probectl.metric."+strings.TrimPrefix(s.Metric, ProbeMetricPrefix), "", 1.0
		switch s.Metric {
		case ProbeMetricPrefix + "success":
			name, unit = "probectl.probe.success", "1"
		case ProbeMetricPrefix + "duration_seconds":
			name, unit, scale = "probectl.probe.duration", "ns", float64(time.Second)
		}
		points := make([]*metricspb.NumberDataPoint, len(s.Points))
		for i, p := range s.Points {
			points[i] = numberPoint(uint64(p.At.UnixNano()), p.Value*scale)
		}
		scope := resources[key].ScopeMetrics[0]
		scope.Metrics = append(scope.Metrics, &metricspb.Metric{Name: name, Unit: unit, Data: &metricspb.Metric_Gauge{Gauge: &metricspb.Gauge{DataPoints: points}}})
	}
	return req
}
