// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package promapi

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/ctlplne/probectl/internal/store/tsdb"
)

// billingStep is what a carrier averages a link's rate over before it sorts the averages.
const billingStep = 5 * time.Minute

// BusyRate is what a rate passed for only a small share of a window, counted as carriers
// do: over averages of five minutes. Measured is how much of the window has readings.
type BusyRate struct {
	Labels   map[string]string
	Rate     float64
	Measured time.Duration
}

// BusyRates reads that for each series of sel over the window before end. Like Totals it
// is a function that the server writes around a selector.
func (u *Upstream) BusyRates(ctx context.Context, sel Selector, q float64, end time.Time, window time.Duration) ([]BusyRate, error) {
	if q < 0 || q > 1 || window < billingStep || window > 366*day {
		return nil, errors.New("promapi: a busy rate is for a share between 0 and 1, over at least five minutes and at most a year")
	}
	target, err := u.route(ctx, sel)
	if err != nil {
		return nil, err
	}
	averages := fmt.Sprintf("avg_over_time(%s[%ds])[%ds:%ds]", sel.String(), int64(billingStep/time.Second), int64(window/time.Second), int64(billingStep/time.Second))
	rates, err := target.around(ctx, sel, "quantile_over_time("+strconv.FormatFloat(q, 'f', -1, 64)+", "+averages+")", end)
	if err != nil {
		return nil, err
	}
	counts, err := target.around(ctx, sel, "count_over_time("+averages+")", end)
	if err != nil {
		return nil, err
	}
	steps := map[string]float64{}
	for _, row := range counts {
		steps[seriesKey("", row.Labels)] = row.Point.Value
	}
	out := make([]BusyRate, 0, len(rates))
	for _, row := range rates {
		if n := steps[seriesKey("", row.Labels)]; n > 0 && !math.IsNaN(row.Point.Value) && !math.IsInf(row.Point.Value, 0) {
			out = append(out, BusyRate{Labels: row.Labels, Rate: row.Point.Value, Measured: time.Duration(n) * billingStep})
		}
	}
	return out, nil
}

// BusyRates is the same over the metrics that the control plane keeps itself.
func BusyRates(snapshot []tsdb.Series, sel Selector, q float64, end time.Time, window time.Duration, maxSeries int) ([]BusyRate, error) {
	series, err := collect(snapshot, sel, end.Add(-window).UnixMilli()+1, end.UnixMilli(), maxSeries)
	if err != nil {
		return nil, err
	}
	out := make([]BusyRate, 0, len(series))
	for _, one := range series {
		type step struct{ sum, n float64 }
		steps := map[int64]*step{}
		for _, p := range one.Points {
			if math.IsNaN(p.Value) {
				continue
			}
			at := p.TimeMillis / billingStep.Milliseconds()
			if steps[at] == nil {
				steps[at] = &step{}
			}
			steps[at].sum, steps[at].n = steps[at].sum+p.Value, steps[at].n+1
		}
		if len(steps) == 0 {
			continue
		}
		averages := make([]float64, 0, len(steps))
		for _, s := range steps {
			averages = append(averages, s.sum/s.n)
		}
		out = append(out, BusyRate{Labels: one.Labels, Rate: quantile(averages, q), Measured: time.Duration(len(steps)) * billingStep})
	}
	return out, nil
}
