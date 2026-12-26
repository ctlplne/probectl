// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"testing"
	"time"
)

func TestSummariesGoOutAtEightInTheMorning(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02 15:04"
	for _, c := range []struct{ cadence, now, from, to, next string }{
		{"daily", "2026-12-23 07:59", "2026-12-21 08:00", "2026-12-22 08:00", "2026-12-23 08:00"},
		{"daily", "2026-12-23 08:00", "2026-12-22 08:00", "2026-12-23 08:00", "2026-12-24 08:00"},
		{"weekly", "2026-12-23 12:00", "2026-12-14 08:00", "2026-12-21 08:00", "2026-12-28 08:00"}, // a Wednesday
		{"weekly", "2026-12-21 07:00", "2026-12-07 08:00", "2026-12-14 08:00", "2026-12-21 08:00"}, // early on a Monday
		{"weekly", "2026-12-20 23:00", "2026-12-07 08:00", "2026-12-14 08:00", "2026-12-21 08:00"}, // late on a Sunday
		{"monthly", "2026-12-23 12:00", "2026-11-01 08:00", "2026-12-01 08:00", "2027-01-01 08:00"},
		{"monthly", "2027-01-01 07:00", "2026-11-01 08:00", "2026-12-01 08:00", "2027-01-01 08:00"},
		// The clocks changed on 25 October: it is still 8 in the morning.
		{"weekly", "2026-10-26 09:00", "2026-10-19 08:00", "2026-10-26 08:00", "2026-11-02 08:00"},
	} {
		now, err := time.ParseInLocation(layout, c.now, berlin)
		if err != nil {
			t.Fatal(err)
		}
		from, to := summarySlot(c.cadence, summaryHour, berlin, now)
		next := nextSummary(c.cadence, summaryHour, berlin, now)
		if from.Format(layout) != c.from || to.Format(layout) != c.to || next.Format(layout) != c.next {
			t.Errorf("%s at %s: from %s to %s, next %s; want %s to %s, next %s", c.cadence, c.now,
				from.Format(layout), to.Format(layout), next.Format(layout), c.from, c.to, c.next)
		}
	}
}

// Somebody who wants it before the evening meeting asks for 17:00, and what it tells ends there.
func TestASummaryComesAtTheHourThatWasAskedFor(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	monday := time.Date(2026, 12, 28, 16, 59, 0, 0, berlin)
	if next := nextSummary("weekly", 17, berlin, monday); !next.Equal(monday.Add(time.Minute)) {
		t.Errorf("at 16:59 on a Monday the next one is at %s", next)
	}
	from, to := summarySlot("weekly", 17, berlin, monday.Add(time.Minute))
	if !to.Equal(monday.Add(time.Minute)) || !from.Equal(to.AddDate(0, 0, -7)) {
		t.Errorf("at 17:00 it tells %s to %s", from, to)
	}
	if next := nextSummary("daily", 0, berlin, monday); next.Hour() != 0 || next.Day() != 29 {
		t.Errorf("a summary at midnight comes at %s", next)
	}
}

func TestSummariesDoNotRoundAFailureAway(t *testing.T) {
	for share, want := range map[float64]string{1: "100%", 0.99999: "99.9%", 0.9994: "99.9%", 0.985: "98.5%", 0.5: "50%", 0.00001: "0.1%", 0: "0%"} {
		if got := percent(share); got != want {
			t.Errorf("percent(%v) = %s, want %s", share, got, want)
		}
	}
	for d, want := range map[time.Duration]string{
		20 * time.Second: "less than a minute", 23 * time.Minute: "23 min", 2 * time.Hour: "2 h",
		150 * time.Minute: "2 h 30 min", 80 * time.Hour: "3 days",
	} {
		if got := humanDuration(d); got != want {
			t.Errorf("humanDuration(%s) = %s, want %s", d, got, want)
		}
	}
	for bytes, want := range map[uint64]string{0: "0 B", 999: "999 B", 1_500_000: "1.5 MB", 820_000_000_000: "820 GB"} {
		if got := humanBytes(bytes); got != want {
			t.Errorf("humanBytes(%d) = %s, want %s", bytes, got, want)
		}
	}
}
