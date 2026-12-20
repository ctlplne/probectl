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

// TestRestoreRebuildsAWindowWithoutCountingAResultTwice (FX-48, F42).
func TestRestoreRebuildsAWindowWithoutCountingAResultTwice(t *testing.T) {
	s := parsed(t)
	eng := NewEngine([]SLO{s}).WithClock(func() time.Time { return sloT })
	// Counted live before the restore; the store holds it too.
	eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, sloT.Add(-2*time.Minute))
	from, before, ok := eng.RestoreWindow("t1", s.Name)
	if !ok || !before.Equal(sloT.Truncate(time.Minute)) || !from.Equal(before.Add(-s.Window)) {
		t.Fatalf("window = %s..%s %v", from, before, ok)
	}
	minutes := append(twoHours(before),
		RestoredMinute{Minute: before.Add(-s.Window - time.Hour), Good: 1, Total: 1}, // older than the window
		RestoredMinute{Minute: before, Good: 1, Total: 1},                            // live counting's minute
		RestoredMinute{Minute: before.Add(-3 * time.Hour), Good: 2, Total: 1},        // malformed
	)
	if merged := eng.Restore("t1", s, before, minutes); merged != 119 {
		t.Fatalf("merged %d minutes, want 119 (one was already counted live)", merged)
	}
	if again := eng.Restore("t1", s, before, minutes); again != 0 {
		t.Fatalf("a second restore merged %d minutes; it must be idempotent", again)
	}
	status := eng.Statuses("t1")[0]
	if status.TotalEvents != 120 || status.Attainment != 114.0/120 || !status.DataSince.Equal(before.Add(-120*time.Minute)) {
		t.Fatalf("status = %+v", status)
	}
	if !status.WindowFilling {
		t.Fatal("two hours of history must not pass for a full 30-day window")
	}
	// A late result for a restored minute belongs to the store; a result in
	// the handover minute is live.
	eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, before.Add(-10*time.Minute))
	eng.ObserveResult("t1", "http", "checkout.acme.example", "", true, before.Add(10*time.Second))
	if total := eng.Statuses("t1")[0].TotalEvents; total != 121 {
		t.Fatalf("total = %d, want 121", total)
	}
	if eng.Restore("t1", s, before.Add(time.Minute), minutes) != 0 {
		t.Fatal("a read for another handover minute merged")
	}
	moved := s
	moved.Target = "elsewhere.example"
	if eng.Restore("t1", moved, before, minutes) != 0 {
		t.Fatal("a read for an old selector merged")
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
