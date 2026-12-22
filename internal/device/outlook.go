// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"cmp"
	"math"
	"slices"
	"time"
)

// Which links fill up, and when. An interface's busy hours say it: the use that is
// passed only 5% of a day (OutlookQuantile), day by day, and the straight line
// through those days. The outlook is a signal for a purchase, so it says nothing
// where the days do not agree on a direction.
const (
	OutlookQuantile = 0.95
	// OutlookHistoryDays is how far back the line looks.
	OutlookHistoryDays = 28
	// OutlookNeedDays is how many days it takes to say anything.
	OutlookNeedDays = 4

	outlookDay = 24 * time.Hour
	// Beyond a year a line through a month is a guess.
	outlookHorizon = 365 * outlookDay
	// Growth counts from two points of use over the days seen, and when the line
	// explains at least two fifths of what the days did.
	outlookLeastGrowth = 2.0
	outlookLeastFit    = 0.4
)

// OutlookState is what an interface's days say.
type OutlookState string

const (
	OutlookReached OutlookState = "reached" // its busy hours are over the threshold now
	OutlookFilling OutlookState = "filling" // it gets there within a year
	OutlookSteady  OutlookState = "steady"
	OutlookYoung   OutlookState = "young" // too few days to say
)

// DailyUse is the busy-hour use of an interface over the day that ends at At, in
// percent of its speed.
type DailyUse struct {
	At      time.Time
	Percent float64
}

// Outlook is where an interface is going.
type Outlook struct {
	State OutlookState `json:"state"`
	// BusyPercent is the use of the latest day's busy hours.
	BusyPercent float64 `json:"busy_percent"`
	// PerWeek is how many points of use a week adds; 0 when the days do not agree.
	PerWeek float64 `json:"percent_per_week"`
	// Days is how many days of history there are.
	Days int `json:"days"`
	// ReachesAt is when the busy hours pass the threshold, when that is within a year.
	ReachesAt *time.Time `json:"reaches_at,omitempty"`
}

// InterfaceOutlook draws the line through an interface's days (oldest first) and
// says when it passes threshold, in percent of the interface's speed.
func InterfaceOutlook(days []DailyUse, threshold float64) Outlook {
	out := Outlook{State: OutlookYoung, Days: len(days)}
	if len(days) == 0 {
		return out
	}
	last := days[len(days)-1]
	out.BusyPercent = last.Percent
	if last.Percent >= threshold {
		out.State = OutlookReached
	}
	if len(days) < OutlookNeedDays {
		return out
	}
	perDay, atLast, fit := fitDays(days)
	span := last.At.Sub(days[0].At).Hours() / 24
	if fit >= outlookLeastFit && math.Abs(perDay*span) >= outlookLeastGrowth {
		out.PerWeek = perDay * 7
	}
	if out.State == OutlookReached {
		return out
	}
	out.State = OutlookSteady
	if out.PerWeek <= 0 {
		return out
	}
	// The line, not the last day, says when: one quiet day must not move it by weeks.
	left := time.Duration(max(0, threshold-atLast) / perDay * float64(outlookDay))
	if left <= outlookHorizon {
		at := last.At.Add(left).UTC().Truncate(time.Hour)
		out.State, out.ReachesAt = OutlookFilling, &at
	}
	return out
}

// fitDays is the least-squares line: its slope a day, its height at the last day,
// and the share of the variation that it explains.
func fitDays(days []DailyUse) (perDay, atLast, fit float64) {
	first := days[0].At
	var n, sx, sy float64
	for _, d := range days {
		n, sx, sy = n+1, sx+d.At.Sub(first).Hours()/24, sy+d.Percent
	}
	mx, my := sx/n, sy/n
	var sxx, sxy, syy float64
	for _, d := range days {
		x, y := d.At.Sub(first).Hours()/24-mx, d.Percent-my
		sxx, sxy, syy = sxx+x*x, sxy+x*y, syy+y*y
	}
	if sxx == 0 || syy == 0 {
		return 0, my, 0
	}
	perDay = sxy / sxx
	return perDay, my + perDay*(days[len(days)-1].At.Sub(first).Hours()/24-mx), sxy * sxy / (sxx * syy)
}

// CompareOutlook puts the most urgent first: over the threshold, then the soonest,
// then the busiest.
func CompareOutlook(a, b Outlook) int {
	rank := func(o Outlook) int {
		return slices.Index([]OutlookState{OutlookReached, OutlookFilling, OutlookSteady, OutlookYoung}, o.State)
	}
	if by := cmp.Compare(rank(a), rank(b)); by != 0 {
		return by
	}
	if a.ReachesAt != nil && b.ReachesAt != nil {
		if by := a.ReachesAt.Compare(*b.ReachesAt); by != 0 {
			return by
		}
	}
	return cmp.Compare(b.BusyPercent, a.BusyPercent)
}
