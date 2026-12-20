// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import (
	"testing"
	"time"
)

// TestRestoreRebuildsTheMonthWithoutCountingAFlowTwice (FX-48, F41): with
// restores enabled, a live flow dated before the handover (a replayed backlog)
// is left to the flow store, later flows count live, a restore rebuilds the
// month from stored flows, and a second pass replaces the first instead of
// adding to it.
func TestRestoreRebuildsTheMonthWithoutCountingAFlowTwice(t *testing.T) {
	now := costT
	e := fixtureEngine(t, DefaultPriceTable(), nil, func() time.Time { return now })
	if _, _, _, ok := e.BeginRestore("t1"); ok {
		t.Fatal("a restore began before restores were enabled")
	}
	if h := e.EnableRestore(); !h.Equal(costT) {
		t.Fatalf("handover = %v", h)
	}
	e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 7 << 30, At: costT.Add(-time.Second)})
	if s := e.Summary("t1"); s.TotalBytes != 0 {
		t.Fatalf("a flow dated before the handover counted live: %+v", s)
	}
	now = costT.Add(time.Minute)
	e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 2 << 30, At: costT.Add(time.Minute)})
	if h := e.EnableRestore(); !h.Equal(costT) {
		t.Fatalf("a second EnableRestore moved the handover to %v", h)
	}

	x, from, before, ok := e.BeginRestore("t1")
	if !ok || !before.Equal(costT) || !from.Equal(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("span = %v..%v (%v)", from, before, ok)
	}
	stored := []RestoredFlow{
		{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC), Bytes: 4 << 30},
		{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: costT.Truncate(time.Hour).Add(-time.Hour), Bytes: 1 << 30},
		{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: costT, Bytes: 9 << 30}, // at the handover: live traffic
	}
	for _, f := range stored {
		x.Add(f)
	}
	if n := x.Commit(); n != 2 {
		t.Fatalf("counted %d stored flows, want 2", n)
	}
	s := e.Summary("t1")
	if s.TotalBytes != 7<<30 || s.ByClass[ClassInterAZ].Bytes != 7<<30 || s.ByTeam["payments"].Bytes != 7<<30 {
		t.Fatalf("summary = %+v; want 5 GiB restored and 2 GiB live", s)
	}
	if !s.DataSince.Equal(time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("data_since = %v; want the oldest restored hour", s.DataSince)
	}

	// The second pass finds the backlog flow stored late and replaces the first.
	x, _, again, _ := e.BeginRestore("t1")
	if !again.Equal(before) {
		t.Fatalf("the second pass moved the handover to %v", again)
	}
	for _, f := range append(stored, RestoredFlow{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: costT.Add(-time.Hour), Bytes: 7 << 30}) {
		x.Add(f)
	}
	if n := x.Commit(); n != 3 {
		t.Fatalf("second pass counted %d, want 3", n)
	}
	if s := e.Summary("t1"); s.TotalBytes != 14<<30 {
		t.Fatalf("after the second pass total = %d GiB, want 14", s.TotalBytes>>30)
	}
	if other := e.Summary("t2"); other.TotalBytes != 0 || !other.DataSince.IsZero() {
		t.Fatalf("another tenant acquired totals: %+v", other)
	}
}

// TestRestoreNeverRaisesABudgetSignalButTheNextFlowJudgesTheMonth: the
// restored month-to-date spend counts toward the budget, the rebuild itself
// raises nothing, and the next live flow against the budget raises one signal
// that names the whole month's spend.
func TestRestoreNeverRaisesABudgetSignalButTheNextFlowJudgesTheMonth(t *testing.T) {
	now := costT
	e := fixtureEngine(t, DefaultPriceTable(), []Budget{{Kind: "team", Name: "payments", MonthlyUSD: 0.15}},
		func() time.Time { return now })
	e.EnableRestore()
	x, _, _, _ := e.BeginRestore("t1")
	// 20 GiB inter-AZ this month = $0.20, over the $0.15 budget.
	x.Add(RestoredFlow{Src: "10.0.1.5", Dst: "10.0.2.7", Hour: time.Date(2026, 6, 3, 8, 0, 0, 0, time.UTC), Bytes: 20 << 30})
	x.Commit()
	s := e.Summary("t1")
	if len(s.Budgets) != 1 || !s.Budgets[0].Exceeded || s.Budgets[0].SpentUSD < 0.19 {
		t.Fatalf("budgets = %+v; the restored spend is missing", s.Budgets)
	}
	sigs := e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 1 << 30, At: costT.Add(time.Second)})
	if len(sigs) != 1 || sigs[0].Attributes["cost.spent_usd"] != "0.21" {
		t.Fatalf("next live flow raised %+v; want one signal for $0.21", sigs)
	}
	if again := e.Observe("t1", FlowSample{Src: "10.0.1.5", Dst: "10.0.2.7", Bytes: 1 << 30, At: costT.Add(2 * time.Second)}); len(again) != 0 {
		t.Fatalf("re-alerted within the month: %+v", again)
	}
	// In the next month the restored spend no longer counts.
	now = time.Date(2026, 7, 1, 0, 0, 1, 0, time.UTC)
	if s := e.Summary("t1"); s.Budgets[0].SpentUSD != 0 {
		t.Fatalf("restored spend leaked into the next month: %+v", s.Budgets)
	}
}
