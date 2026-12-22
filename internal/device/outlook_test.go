// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package device

import (
	"slices"
	"testing"
	"time"
)

var outlookEnd = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// daysOf ends the given days at outlookEnd.
func daysOf(percent ...float64) []DailyUse {
	out := make([]DailyUse, len(percent))
	for i, p := range percent {
		out[i] = DailyUse{At: outlookEnd.AddDate(0, 0, i-len(percent)+1), Percent: p}
	}
	return out
}

func TestInterfaceOutlook(t *testing.T) {
	month := make([]float64, 28)
	for i := range month {
		month[i] = 40 + float64(i)*0.5 + []float64{-2, 1, 2, 1, 0, -1, -1}[i%7] // weekends are quieter
	}
	for name, tc := range map[string]struct {
		days    []DailyUse
		state   OutlookState
		inDays  int
		perWeek float64
	}{
		"grows two points a day":        {daysOf(50, 52, 54, 56, 58, 60), OutlookFilling, 10, 14},
		"grows through quiet weekends":  {daysOf(month...), OutlookFilling, 53, 3.5},
		"over the threshold already":    {daysOf(78, 79, 81, 84), OutlookReached, 0, 14},
		"over it, and too young to say": {daysOf(95), OutlookReached, 0, 0},
		"shrinks":                       {daysOf(70, 66, 61, 55), OutlookSteady, 0, -35},
		"goes up and down":              {daysOf(30, 60, 25, 65, 28, 58), OutlookSteady, 0, 0},
		"does not move":                 {daysOf(20, 20, 20, 20), OutlookSteady, 0, 0},
		"grows, but not within a year":  {daysOf(1, 1.7, 2.4, 3.1, 3.2, 3.2), OutlookFilling, 164, 0},
		"creeps":                        {daysOf(10, 10.1, 10.2, 10.3), OutlookSteady, 0, 0},
		"three days":                    {daysOf(10, 40, 70), OutlookYoung, 0, 0},
		"nothing":                       {nil, OutlookYoung, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := InterfaceOutlook(tc.days, 80)
			if got.State != tc.state || got.Days != len(tc.days) {
				t.Fatalf("got %+v, want %s", got, tc.state)
			}
			if tc.perWeek != 0 && (got.PerWeek < tc.perWeek-1.2 || got.PerWeek > tc.perWeek+1.2) {
				t.Errorf("%.2f points a week, want about %.1f", got.PerWeek, tc.perWeek)
			}
			if (got.ReachesAt != nil) != (tc.state == OutlookFilling) {
				t.Fatalf("a date goes with a link that fills up: %+v", got)
			}
			if got.ReachesAt != nil {
				if in := int(got.ReachesAt.Sub(outlookEnd).Hours() / 24); in < tc.inDays-4 || in > tc.inDays+4 {
					t.Errorf("in %d days, want about %d", in, tc.inDays)
				}
			}
		})
	}
}

func TestCompareOutlookPutsTheUrgentFirst(t *testing.T) {
	soon, late := outlookEnd.AddDate(0, 0, 3), outlookEnd.AddDate(0, 0, 90)
	all := []Outlook{
		{State: OutlookYoung, BusyPercent: 99},
		{State: OutlookSteady, BusyPercent: 10},
		{State: OutlookFilling, BusyPercent: 70, ReachesAt: &late},
		{State: OutlookSteady, BusyPercent: 60},
		{State: OutlookFilling, BusyPercent: 40, ReachesAt: &soon},
		{State: OutlookReached, BusyPercent: 85},
	}
	slices.SortStableFunc(all, CompareOutlook)
	want := []float64{85, 40, 70, 60, 10, 99}
	for i, o := range all {
		if o.BusyPercent != want[i] {
			t.Fatalf("order = %+v, want busy hours %v", all, want)
		}
	}
}
