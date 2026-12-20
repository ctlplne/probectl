// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"testing"
	"time"
)

// twoHours is two hours of restored one-a-minute results before before,
// failing every twentieth minute.
func twoHours(before time.Time) []RestoredMinute {
	var minutes []RestoredMinute
	for i := 1; i <= 120; i++ {
		good := uint64(1)
		if i%20 == 0 {
			good = 0
		}
		minutes = append(minutes, RestoredMinute{Minute: before.Add(-time.Duration(i) * time.Minute), Good: good, Total: 1})
	}
	return minutes
}

// TestRestoreRebuildsAWindowWithoutCountingAResultTwice (FX-48, F42): the
// handover falls inside a minute; results stored before it in that minute are
// restored and later ones count live, so the handover minute loses nothing;
// what was counted live before the restore opened is left to the store; and a
// later pass replaces the first.
func TestRestoreRebuildsAWindowWithoutCountingAResultTwice(t *testing.T) {
	s := parsed(t)
	now := sloT.Add(30 * time.Second)
	eng := NewEngine([]SLO{s}).WithClock(func() time.Time { return now })
	// Counted live before the restore opened; the store holds it too.
	eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, sloT.Add(-2*time.Minute))
	from, before, ok := eng.RestoreWindow("t1", s.Name)
	if !ok || !before.Equal(now) || !from.Equal(now.Add(-s.Window)) {
		t.Fatalf("window = %s..%s %v", from, before, ok)
	}
	if st := eng.Statuses("t1")[0]; st.TotalEvents != 0 || !st.DataSince.IsZero() {
		t.Fatalf("the live count from before the handover was kept: %+v", st)
	}
	minute := now.Truncate(time.Minute) // the handover minute
	minutes := append(twoHours(minute),
		RestoredMinute{Minute: minute, Good: 1, Total: 1},                         // stored before the handover
		RestoredMinute{Minute: now.Add(-s.Window - time.Hour), Good: 1, Total: 1}, // older than the window
		RestoredMinute{Minute: now.Add(time.Minute), Good: 1, Total: 1},           // after the handover: live
		RestoredMinute{Minute: minute.Add(-3 * time.Hour), Good: 2, Total: 1},     // malformed
	)
	if restored := eng.Restore("t1", s, before, minutes); restored != 121 {
		t.Fatalf("restored %d minutes, want 121", restored)
	}
	if again := eng.Restore("t1", s, before, minutes); again != 121 {
		t.Fatalf("a second pass restored %d minutes; it must replace the first", again)
	}
	status := eng.Statuses("t1")[0]
	if status.TotalEvents != 121 || status.Attainment != 115.0/121 || !status.DataSince.Equal(minute.Add(-120*time.Minute)) {
		t.Fatalf("status = %+v", status)
	}
	if !status.WindowFilling {
		t.Fatal("two hours of history must not pass for a full 30-day window")
	}
	// A late result dated before the handover belongs to the store; one after
	// it counts live, in the handover minute too.
	eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, minute.Add(10*time.Second))
	eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, now.Add(10*time.Second))
	if total := eng.Statuses("t1")[0].TotalEvents; total != 122 {
		t.Fatalf("total = %d, want 122", total)
	}
	// A later pass finds one more result stored in the handover minute.
	minutes[120] = RestoredMinute{Minute: minute, Good: 2, Total: 2}
	if eng.Restore("t1", s, before, minutes); eng.Statuses("t1")[0].TotalEvents != 123 {
		t.Fatalf("after the later pass total = %d, want 123", eng.Statuses("t1")[0].TotalEvents)
	}
	if eng.Restore("t1", s, before.Add(time.Second), minutes) != 0 {
		t.Fatal("a read for another handover restored")
	}
	moved := s
	moved.Target = "elsewhere.example"
	if eng.Restore("t1", moved, before, minutes) != 0 {
		t.Fatal("a read for an old selector restored")
	}
	if _, _, ok := eng.RestoreWindow("t1", "no-such-slo"); ok {
		t.Fatal("an unknown SLO has a restore window")
	}
}

// TestRestoreNeverPagesButTheNextResultJudgesTheWholeWindow: a restored hour
// of failures raises nothing by itself; the next live result evaluates the
// restored window and fires the fast burn window.
func TestRestoreNeverPagesButTheNextResultJudgesTheWholeWindow(t *testing.T) {
	s := parsed(t)
	eng := NewEngine([]SLO{s}).WithClock(func() time.Time { return sloT })
	_, before, _ := eng.RestoreWindow("t1", s.Name)
	var failing []RestoredMinute
	for i := 1; i <= 60; i++ {
		failing = append(failing, RestoredMinute{Minute: before.Add(-time.Duration(i) * time.Minute), Total: 1})
	}
	if merged := eng.Restore("t1", s, before, failing); merged != 60 {
		t.Fatalf("merged %d", merged)
	}
	if firing := eng.Statuses("t1")[0].BurnRates[0].Firing; firing {
		t.Fatal("a restore must not latch a burn")
	}
	signals := eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, sloT)
	if len(signals) == 0 || signals[0].Attributes["slo.window"] != "fast" {
		t.Fatalf("signals = %+v, want the fast window from the restored hour", signals)
	}
}
