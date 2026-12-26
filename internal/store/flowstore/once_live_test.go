// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package flowstore

import (
	"log/slog"
	"slices"
	"testing"
	"time"
)

// TestAStreamCountsTrafficOnce: the costs add up what comes in, and not what the store has.
func TestAStreamCountsTrafficOnce(t *testing.T) {
	for _, c := range onceCases() {
		t.Run(c.name, func(t *testing.T) {
			end := time.Now().UTC()
			rows := c.rows("t", end)
			percent := uint64(6) // whoever takes the word over from a silent router waits for three minutes
			if c.about != 0 {
				_, c.sent = sampledReports("t", end)
				percent = 10
			}
			slices.SortStableFunc(rows, func(a, b Row) int { return a.TS.Compare(b.TS) })
			store := memoryWith(t, "t", rows) // it has learned who stands in a row
			live := NewOnceLive(store, slog.New(slog.DiscardHandler))
			var counted uint64
			for _, r := range rows {
				if live.Counts(t.Context(), "t", r.SrcAddr, r.DstAddr, r.Exporter, r.AgentID, r.BytesScaled, r.TS) {
					counted += r.BytesScaled
				}
				if !live.Counts(t.Context(), "neighbor", r.SrcAddr, r.DstAddr, r.Exporter, r.AgentID, r.BytesScaled, r.TS) {
					t.Fatal("what one tenant's routers say was held against another tenant's")
				}
			}
			if !near(counted, c.sent, percent) {
				t.Errorf("%d bytes count, and %d were sent", counted, c.sent)
			}
		})
	}
}

// TestTheRouterThatSeesMoreTakesTheWord: the first one to speak of two addresses sees a tenth of their traffic.
func TestTheRouterThatSeesMoreTakesTheWord(t *testing.T) {
	a, b := reporter{"a", ""}, reporter{"b", ""}
	row, pair := inARow{{a, b}: true, {b, a}: true}, &oncePair{}
	at, counted := time.Now(), uint64(0)
	for range 100 {
		at = at.Add(time.Minute)
		for who, bytes := range map[reporter]uint64{a: 1_000_000, b: 10_000_000} {
			if pair.counts(who, bytes, at, row) {
				counted += bytes
			}
		}
	}
	if counted < 900_000_000 || counted > 1_050_000_000 { // ten reports pass before b has the word
		t.Errorf("%d bytes count, and router b saw 1000000000", counted)
	}
}

func TestAStreamWithoutAStoreCountsAll(t *testing.T) {
	if !(*OnceLive)(nil).Counts(t.Context(), "t", "a", "b", "r", "c", 1, time.Now()) || NewOnceLive(nil, nil) != nil {
		t.Error("without a store nothing may be left out")
	}
}
