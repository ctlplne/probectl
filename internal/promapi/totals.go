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
	"time"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// Total is what the samples of one series add up to in a time window, and how many there
// were.
type Total struct {
	Labels     map[string]string
	Sum, Count float64
}

// Totals adds up each series over the window before end. Like DailyQuantile it is a
// function that the server writes around a selector, so the tenant scopes every sample.
func (u *Upstream) Totals(ctx context.Context, sel Selector, end time.Time, window time.Duration) ([]Total, error) {
	if window < time.Second || window > 366*day {
		return nil, errors.New("promapi: a total is over at least a second and at most a year")
	}
	target, err := u.route(ctx, sel)
	if err != nil {
		return nil, err
	}
	found := map[string]*Total{}
	var order []string
	for _, function := range []string{"sum_over_time", "count_over_time"} {
		rows, err := target.around(ctx, sel, fmt.Sprintf("%s(%s[%ds])", function, sel.String(), int64(window/time.Second)), end)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			key := seriesKey("", row.Labels)
			if found[key] == nil {
				found[key] = &Total{Labels: row.Labels}
				order = append(order, key)
			}
			if function == "sum_over_time" {
				found[key].Sum = row.Point.Value
			} else {
				found[key].Count = row.Point.Value
			}
		}
	}
	out := make([]Total, 0, len(order))
	for _, key := range order {
		if one := found[key]; one.Count > 0 && !math.IsNaN(one.Sum) && !math.IsInf(one.Sum, 0) {
			out = append(out, *one)
		}
	}
	return out, nil
}

type vectorRow struct {
	Labels map[string]string `json:"metric"`
	Point  rawMatrixPoint    `json:"value"`
}

// around asks for an expression that the server wrote around sel, at one moment. u is
// already the upstream that keeps the selector's tenant.
func (u *Upstream) around(ctx context.Context, sel Selector, expression string, at time.Time) ([]vectorRow, error) {
	res, err := u.get(ctx, "/api/v1/query", url.Values{"query": {expression}, "time": {formatTime(at)}})
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, fmt.Errorf("promapi: upstream status %d", res.Status)
	}
	if len(res.Body) > maxDailyResponse {
		return nil, errors.New("promapi: the answer is too long to read")
	}
	var wire struct {
		Status string `json:"status"`
		Data   struct {
			Type   string      `json:"resultType"`
			Series []vectorRow `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(res.Body, &wire); err != nil || wire.Status != "success" || wire.Data.Type != "vector" {
		return nil, errors.New("promapi: expected one value for each series")
	}
	for _, row := range wire.Data.Series {
		// The function drops the metric's name; every label of the selector stays.
		if !sel.Matches(sel.Metric, row.Labels) {
			return nil, errors.New("promapi: unexpected series in the answer")
		}
		delete(row.Labels, "__name__")
	}
	return wire.Data.Series, nil
}

// Totals is the same over the metrics that the control plane keeps itself.
func Totals(snapshot []tsdb.Series, sel Selector, end time.Time, window time.Duration, maxSeries int) ([]Total, error) {
	series, err := collect(snapshot, sel, end.Add(-window).UnixMilli()+1, end.UnixMilli(), maxSeries)
	if err != nil {
		return nil, err
	}
	out := make([]Total, 0, len(series))
	for _, one := range series {
		total := Total{Labels: one.Labels}
		for _, p := range one.Points {
			if !math.IsNaN(p.Value) {
				total.Sum += p.Value
				total.Count++
			}
		}
		if total.Count > 0 {
			out = append(out, total)
		}
	}
	return out, nil
}
