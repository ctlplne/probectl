// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package promapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

const (
	day = 24 * time.Hour
	// maxDailyResponse bounds an answer: 5,000 interfaces over a month fit in a quarter.
	maxDailyResponse = 32 << 20
)

// DailyQuantile says what each series passed for only 1-q of the time, for each of
// the last days, each ending at the time of day of end. The callers of the metrics
// API may send selectors alone; this is the one function around a selector, and
// the server writes it, so that the tenant still scopes every sample it reads.
func (u *Upstream) DailyQuantile(ctx context.Context, sel Selector, q float64, end time.Time, days int) ([]ResultSeries, error) {
	if q < 0 || q > 1 || days < 1 || days > 366 {
		return nil, errors.New("promapi: a daily quantile is for a share between 0 and 1 and at most a year")
	}
	target, err := u.route(ctx, sel)
	if err != nil {
		return nil, err
	}
	res, err := target.get(ctx, "/api/v1/query_range", url.Values{
		"query": {fmt.Sprintf("quantile_over_time(%s, %s[1d])", strconv.FormatFloat(q, 'f', -1, 64), sel.String())},
		"start": {formatTime(end.Add(-day * time.Duration(days-1)))},
		"end":   {formatTime(end)},
		"step":  {strconv.Itoa(int(day / time.Second))},
	})
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, fmt.Errorf("promapi: daily quantile: upstream status %d", res.Status)
	}
	if len(res.Body) > maxDailyResponse {
		return nil, errors.New("promapi: the daily quantiles are too many to read")
	}
	var wire struct {
		Status string `json:"status"`
		Data   struct {
			Type   string            `json:"resultType"`
			Series []rawMatrixSeries `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(res.Body, &wire); err != nil || wire.Status != "success" || wire.Data.Type != "matrix" {
		return nil, errors.New("promapi: expected a matrix of daily quantiles")
	}
	out := make([]ResultSeries, 0, len(wire.Data.Series))
	for _, row := range wire.Data.Series {
		// The function drops the metric's name; every label of the selector stays.
		if !sel.Matches(sel.Metric, row.Labels) {
			return nil, errors.New("promapi: unexpected series among the daily quantiles")
		}
		delete(row.Labels, "__name__")
		points := make([]Point, 0, len(row.Points))
		for _, p := range row.Points {
			if !math.IsNaN(p.Value) && !math.IsInf(p.Value, 0) {
				points = append(points, Point(p))
			}
		}
		out = append(out, ResultSeries{Metric: sel.Metric, Labels: row.Labels, Points: points})
	}
	return out, nil
}

// DailyQuantile is the same over the metrics that the control plane keeps itself.
func DailyQuantile(snapshot []tsdb.Series, sel Selector, q float64, end time.Time, days, maxSeries int) ([]ResultSeries, error) {
	first := end.Add(-day * time.Duration(days))
	series, err := collect(snapshot, sel, first.UnixMilli(), end.UnixMilli(), maxSeries)
	if err != nil {
		return nil, err
	}
	for i, one := range series {
		points := make([]Point, 0, days)
		for d := 1; d <= days; d++ {
			from, to := first.Add(day*time.Duration(d-1)).UnixMilli(), first.Add(day*time.Duration(d)).UnixMilli()
			var values []float64
			for _, p := range one.Points {
				if p.TimeMillis > from && p.TimeMillis <= to && !math.IsNaN(p.Value) {
					values = append(values, p.Value)
				}
			}
			if len(values) > 0 {
				points = append(points, Point{TimeMillis: to, Value: quantile(values, q)})
			}
		}
		series[i].Points = points
	}
	return series, nil
}

// quantile interpolates between the two nearest ranks, as Prometheus does.
func quantile(values []float64, q float64) float64 {
	sort.Float64s(values)
	rank := q * float64(len(values)-1)
	low := int(math.Floor(rank))
	high := min(low+1, len(values)-1)
	return values[low] + (values[high]-values[low])*(rank-float64(low))
}
