// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/ai"
	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/tsdb"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// metricsEvidenceSource adapts the production TSDB writer to ai.MetricsSource.
// It always injects tenant_id into the selector before reading. Unanchored
// questions return no metric rows instead of scanning every tenant series.
type metricsEvidenceSource struct {
	writer     tsdb.Writer
	pathHealth *Server
	pool       *pgxpool.Pool // names the tenant's tests and agents; nil leaves their addresses
}

type instantVectorSource interface {
	InstantVector(context.Context, string) ([]tsdb.LabeledSample, error)
}

var metricNameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

func (s metricsEvidenceSource) QueryMetrics(ctx context.Context, tenant string, sel map[string]string, r ai.TimeRange, limit int) ([]ai.Row, error) {
	if _, selected := sel["path_test_id"]; selected {
		return s.queryPathHealthRCA(ctx, tenant, sel)
	}
	if s.writer == nil || !metricQueryAnchored(sel) {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	selector := metricsSelector(sel, tenant)
	var rows []ai.Row
	if snap, ok := s.writer.(promSnapshotter); ok {
		var err error
		if rows, err = queryMemoryMetrics(snap.Snapshot(), selector, r); err != nil {
			return nil, err
		}
	} else if upstream, ok := s.writer.(instantVectorSource); ok {
		samples, err := upstream.InstantVector(ctx, selector.String())
		if err != nil {
			return nil, err
		}
		for _, sample := range samples {
			rows = append(rows, metricSampleRow(metricName(sample.Labels), sample.Labels, sample.Value, time.Time{}))
		}
	}
	rows = mostTelling(rows, limit)
	return rows, s.nameSubjects(ctx, tenant, rows)
}

// mostTelling keeps the rows that say the most: first what fails, then whether a test works and
// how long it took, then everything else.
func mostTelling(rows []ai.Row, limit int) []ai.Row {
	rank := func(row ai.Row) int {
		metric, _ := row["metric"].(string)
		switch value, _ := row["value"].(float64); {
		case (metric == alert.ProbeSuccessMetric || metric == alert.AgentUpMetric || metric == alert.DeviceReachableMetric) && value == 0:
			return 0
		case metric == alert.ProbeSuccessMetric:
			return 1
		case metric == "probectl_probe_duration_seconds" || metric == "probectl_probe_rtt_avg_ms" || metric == "probectl_probe_loss_ratio" && value > 0:
			return 2
		default:
			return 3
		}
	}
	slices.SortStableFunc(rows, func(a, b ai.Row) int { return cmp.Compare(rank(a), rank(b)) })
	return rows[:min(len(rows), limit)]
}

// nameSubjects gives each row a sentence for a title: the test, device or address that was
// measured, and what the value says about it.
func (s metricsEvidenceSource) nameSubjects(ctx context.Context, tenant string, rows []ai.Row) error {
	field := func(row ai.Row, key string) string { text, _ := row[key].(string); return text }
	var tests, agents []string
	for _, row := range rows {
		tests, agents = append(tests, field(row, "test_id")), append(agents, field(row, "agent_id"))
	}
	var testNames, agentNames map[string]string
	if s.pool != nil && len(rows) != 0 {
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenant)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			if testNames, err = (store.Tests{}).Names(ctx, sc, tests); err != nil {
				return err
			}
			agentNames, err = (store.Agents{}).Names(ctx, sc, agents)
			return err
		}); err != nil {
			return err
		}
	}
	for _, row := range rows {
		value, _ := row["value"].(float64)
		subject := cmp.Or(testNames[field(row, "test_id")], field(row, "target"), "It")
		row["title"] = subject + " " + alert.Reading(field(row, "metric"), value)
		if agent := agentNames[field(row, "agent_id")]; agent != "" {
			row["summary"] = "measured by " + agent
		}
	}
	return nil
}

func queryMemoryMetrics(snapshot []tsdb.Series, selector promapi.Selector, r ai.TimeRange) ([]ai.Row, error) {
	end := r.End
	if end.IsZero() {
		end = time.Now()
	}
	start := r.Start
	if start.IsZero() {
		start = end.Add(-time.Hour)
	}
	series, err := promapi.Range(snapshot, selector, start, end, maxMetricEvidenceSeries)
	if err != nil {
		return nil, err
	}
	rows := make([]ai.Row, 0, len(series))
	for _, rs := range series {
		if len(rs.Points) == 0 {
			continue
		}
		point := rs.Points[len(rs.Points)-1]
		rows = append(rows, metricSampleRow(rs.Metric, rs.Labels, point.Value, time.UnixMilli(point.TimeMillis).UTC()))
	}
	return rows, nil
}

// maxMetricEvidenceSeries bounds what one question reads before the telling rows are chosen.
const maxMetricEvidenceSeries = 5000

func metricQueryAnchored(sel map[string]string) bool {
	for _, key := range []string{"metric", "target", "prefix", "node", "service", "agent_id", "instance", "job"} {
		if sel[key] != "" {
			return true
		}
	}
	return false
}

func metricsSelector(sel map[string]string, tenant string) promapi.Selector {
	out := promapi.Selector{}
	if metric := sel["metric"]; metricNameRE.MatchString(metric) {
		out.Metric = metric
	}
	for _, key := range []string{"target", "prefix", "node", "service", "agent_id", "instance", "job"} {
		if v := sel[key]; v != "" {
			out.Matchers = append(out.Matchers, promapi.Matcher{Name: metricSubjectLabel(key), Op: "=", Value: v})
		}
	}
	return promapi.ForceTenant(out, tenant)
}

// targetLabel is the label a probe series names its target host with: the
// OTel server.address attribute, promoted to a Prometheus label by the result
// pipeline (internal/pipeline). No shipped series carries a "target" label.
const targetLabel = "server_address"

// metricSubjectLabel maps a question's subject key to the label the shipped
// series carry it under. A subject's target is the host a test probes, which
// every probe series labels server_address; matching a "target" label instead
// found no series on a real TSDB, so no metric ever reached an answer
// (DPR-297).
func metricSubjectLabel(key string) string {
	if key == "target" {
		return targetLabel
	}
	return key
}

func metricSampleRow(metric string, labels map[string]string, value float64, at time.Time) ai.Row {
	row := ai.Row{
		"metric": metric,
		"value":  value,
		"plane":  "metrics",
		"title":  metric,
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	row["timestamp"] = at
	// DPR-308: test_id names the one definition a probe series belongs to
	// (DPR-066). Two tests against one host (here first-data's /readyz and the
	// tenant's service, both on 127.0.0.1) are distinct series with the same
	// agent and server_address; without it a cited value could not be
	// followed back to the series it was read from.
	for _, key := range []string{"target", "prefix", "node", "service", "agent_id", "test_id", "instance", "job", "unit"} {
		if v := labels[key]; v != "" {
			row[key] = v
		}
	}
	if v := labels[targetLabel]; v != "" && row["target"] == nil {
		row["target"] = v
	}
	if row["target"] == nil {
		if v := labels["instance"]; v != "" {
			row["target"] = v
		}
	}
	return row
}

func metricName(labels map[string]string) string {
	if labels == nil {
		return "metric"
	}
	if n := labels["__name__"]; n != "" {
		return n
	}
	if n := labels["metric"]; n != "" {
		return n
	}
	return "metric"
}
