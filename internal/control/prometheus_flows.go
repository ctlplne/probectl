// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/promapi"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

// flowRateMetric is how Grafana reads traffic: the bits a second of the largest
// senders, networks, services or sites. No such series is stored. It is worked out from
// the flow records when it is asked for, so a chart in Grafana and the Flow page agree.
const flowRateMetric = "probectl_flow_bits_per_second"

const (
	flowRateRows     = 10              // the largest that an instant query lists
	flowRateLookback = 5 * time.Minute // what "now" is an average of
	flowRatePoints   = 1000            // the most points of one line
	flowRateChoices  = 100             // the most values offered for a label
)

// flowRateFields are the labels that narrow the traffic.
var flowRateFields = []string{
	string(flowstore.FilterSrc), string(flowstore.FilterDst), string(flowstore.FilterSrcASN),
	string(flowstore.FilterDstASN), string(flowstore.FilterASName), string(flowstore.FilterSrcCountry),
	string(flowstore.FilterDstCountry), string(flowstore.FilterPort), string(flowstore.FilterProtocol),
	string(flowstore.FilterExporter), string(flowstore.FilterSite),
}

type flowRateQuery struct {
	by      string
	filters []flowstore.Filter
}

func metricOf(sel promapi.Selector) string {
	if sel.Metric != "" {
		return sel.Metric
	}
	for _, m := range sel.Matchers {
		if m.Name == "__name__" && m.Op == "=" {
			return m.Value
		}
	}
	return ""
}

// flowRateOf reads a selector for the flow rate. A nil answer is a selector for some
// other series.
func flowRateOf(sel promapi.Selector) (*flowRateQuery, error) {
	if metricOf(sel) != flowRateMetric {
		return nil, nil
	}
	query := &flowRateQuery{by: flowstore.BySrc}
	for _, m := range sel.Matchers {
		switch {
		case m.Name == "__name__" || m.Name == promapi.TenantLabel:
		case m.Op != "=":
			return query, fmt.Errorf(`%s takes labels as %s="value", not with %s`, flowRateMetric, m.Name, m.Op)
		case m.Name == "by":
			query.by = m.Value
		case slices.Contains(flowRateFields, m.Name):
			query.filters = append(query.filters, flowstore.Filter{Field: flowstore.FilterField(m.Name), Value: m.Value})
		default:
			return query, fmt.Errorf("%s has no label %q to choose by; it has by, %s", flowRateMetric, m.Name, strings.Join(flowRateFields, ", "))
		}
	}
	return query, nil
}

// flowRatesReady answers a caller who may not read traffic, a server without any, and a
// selector with a problem.
func (s *Server) flowRatesReady(w http.ResponseWriter, r *http.Request, tenant string, problem error) bool {
	if !s.mayReadFlows(r.Context(), tenant) {
		promapi.WriteError(w, http.StatusForbidden, "forbidden", "traffic needs the "+permFlowRead+" permission")
		return false
	}
	if s.flowStore == nil {
		promapi.WriteError(w, http.StatusServiceUnavailable, "unavailable", "this server keeps no flow records")
		return false
	}
	if problem != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", problem.Error())
		return false
	}
	return true
}

func (s *Server) mayReadFlows(ctx context.Context, tenant string) bool {
	return s.authorize(ctx, auth.PrincipalFrom(ctx), permFlowRead, auth.RBACGlobal, map[string]string{auth.ResourceTenantKey: tenant}) == nil
}

// writeFlowRatesNow answers an instant query: one value for each of the largest.
func (s *Server) writeFlowRatesNow(w http.ResponseWriter, r *http.Request, tenant string, query *flowRateQuery, problem error, at time.Time, render func([]promapi.ResultSeries) any) error {
	if !s.flowRatesReady(w, r, tenant, problem) {
		return nil
	}
	rows, _, _, err := s.topTraffic(r.Context(), flowstore.TopQuery{
		TenantID: tenant, By: query.by, Filters: query.filters, Limit: flowRateRows,
		Window: flowRateLookback, Bucket: flowRateLookback, Now: at,
	})
	if err != nil {
		return writeFlowRateError(w, err)
	}
	out := make([]promapi.ResultSeries, 0, len(rows))
	for _, row := range rows {
		out = append(out, promapi.ResultSeries{
			Metric: flowRateMetric, Labels: flowRateLabels(tenant, query.by, row.Key, row.Detail),
			Points: []promapi.Point{{TimeMillis: at.UnixMilli(), Value: float64(row.Bytes) * 8 / flowRateLookback.Seconds()}},
		})
	}
	promapi.WriteSuccess(w, render(out))
	return nil
}

// writeFlowRates answers a range query: a line for each of the largest over the window.
func (s *Server) writeFlowRates(w http.ResponseWriter, r *http.Request, tenant string, query *flowRateQuery, problem error, start, end time.Time, step string) error {
	if !s.flowRatesReady(w, r, tenant, problem) {
		return nil
	}
	if now := time.Now(); end.After(now) {
		end = now
	}
	every, bucket, err := flowRateStep(step, end.Sub(start))
	if err != nil {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", err.Error())
		return nil
	}
	rows, points, _, err := s.topTraffic(r.Context(), flowstore.TopQuery{
		TenantID: tenant, By: query.by, Filters: query.filters, Limit: flowRateRows,
		Window: max(end.Sub(start), time.Minute), Bucket: bucket, Now: end,
	})
	if err != nil {
		return writeFlowRateError(w, err)
	}
	promapi.WriteSuccess(w, promapi.MatrixData(flowRateLines(tenant, query.by, rows, points, start, end, every, bucket)))
	return nil
}

func writeFlowRateError(w http.ResponseWriter, err error) error {
	if refusal, ok := apierror.As(err); ok && refusal.Kind == apierror.KindBadRequest {
		promapi.WriteError(w, http.StatusBadRequest, "bad_data", refusal.Message)
		return nil
	}
	return err
}

// flowRateStep is the time between two points, as Grafana asks for it but no finer than a
// chart can show, and the whole minutes that each point is an average of.
func flowRateStep(step string, window time.Duration) (every, bucket time.Duration, err error) {
	every = time.Minute
	if step != "" {
		seconds, notSeconds := strconv.ParseFloat(step, 64)
		if notSeconds == nil {
			every = time.Duration(seconds * float64(time.Second))
		} else if every, err = time.ParseDuration(step); err != nil {
			return 0, 0, fmt.Errorf("invalid step %q", step)
		}
	}
	every = max(every, window/flowRatePoints, time.Second)
	return every, (max(every, time.Minute) + time.Minute - 1).Truncate(time.Minute), nil
}

// flowRateLines turns the bytes of each time bucket into a rate, with a point at every
// step: Grafana takes a step without one for a gap. While there is any traffic, a line
// without bytes is at zero, so that stacked charts add up; before the first traffic and
// after the last, nothing is claimed. The first and the last bucket may lie partly
// outside the window: their bytes are spread over the part inside, and a bucket with less
// than half inside is left out.
func flowRateLines(tenant, by string, rows []flowstore.TopRow, points []flowstore.SeriesPoint, start, end time.Time, every, bucket time.Duration) []promapi.ResultSeries {
	type identity struct{ key, detail string }
	bytes := map[identity]map[int64]uint64{}
	first, last := int64(math.MaxInt64), int64(0)
	for _, point := range points {
		id := identity{point.Key, point.Detail}
		if bytes[id] == nil {
			bytes[id] = map[int64]uint64{}
		}
		at := point.TS.Unix()
		bytes[id][at] += point.Bytes
		first, last = min(first, at), max(last, at)
	}
	width := int64(bucket / time.Second)
	out := []promapi.ResultSeries{}
	for _, row := range rows {
		line := bytes[identity{row.Key, row.Detail}]
		if line == nil {
			continue // more rows are listed than lines are drawn
		}
		series := promapi.ResultSeries{Metric: flowRateMetric, Labels: flowRateLabels(tenant, by, row.Key, row.Detail)}
		for t := start; !t.After(end); t = t.Add(every) {
			at := t.Unix() / width * width
			inside := min(at+width, end.Unix()) - max(at, start.Unix())
			if at < first || at > last || inside*2 < width {
				continue
			}
			series.Points = append(series.Points, promapi.Point{TimeMillis: t.UnixMilli(), Value: float64(line[at]) * 8 / float64(inside)})
		}
		out = append(out, series)
	}
	return out
}

// flowRateLabels name a line. "name" is what a person calls it.
func flowRateLabels(tenant, by, key, detail string) map[string]string {
	name := key
	switch {
	case by == flowstore.ByPair:
		name = key + " → " + detail
	case by == flowstore.BySrcASN || by == flowstore.ByDstASN:
		name = strings.TrimSpace("AS" + key + " " + detail)
	case by == flowstore.ByPort && detail != "" && !strings.Contains(detail, key):
		name = detail + " (" + key + ")"
	case detail != "":
		name = detail
	}
	return map[string]string{promapi.TenantLabel: tenant, "by": by, "key": key, "name": name}
}

func flowRateLabelNames() []string {
	return withValues([]string{"__name__", "by", "key", "name", promapi.TenantLabel}, flowRateFields)
}

// writeFlowRateLabelValues offers the choices for one label of the flow rate. For what
// traffic can be narrowed by, those are the largest of the last hour.
func (s *Server) writeFlowRateLabelValues(w http.ResponseWriter, r *http.Request, tenant, label string) error {
	if !s.flowRatesReady(w, r, tenant, nil) {
		return nil
	}
	choices := []string{}
	switch {
	case label == "__name__":
		choices = []string{flowRateMetric}
	case label == "by":
		choices = flowstore.TopGroupings
	case slices.Contains(flowRateFields, label):
		rows, _, _, err := s.topTraffic(r.Context(), flowstore.TopQuery{TenantID: tenant, By: label, Limit: flowRateChoices, Window: time.Hour})
		if err != nil {
			return writeFlowRateError(w, err)
		}
		for _, row := range rows {
			choices = append(choices, row.Key)
		}
	}
	promapi.WriteSuccess(w, withValues(nil, choices))
	return nil
}

// withValues is a sorted list of both, each value once.
func withValues(list, more []string) []string {
	out := slices.Concat([]string{}, list, more)
	slices.Sort(out)
	return slices.Compact(out)
}

// asksForFlowRate reports whether every selector is for the flow rate, and whether any
// of them would find it among others.
func asksForFlowRate(sels []promapi.Selector) (only, among bool) {
	only = len(sels) > 0
	for _, sel := range sels {
		only = only && metricOf(sel) == flowRateMetric
		tenant, _ := sel.TenantScoped()
		among = among || sel.Matches(flowRateMetric, map[string]string{promapi.TenantLabel: tenant})
	}
	return only, among
}
