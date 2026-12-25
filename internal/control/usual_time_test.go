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

func TestWhatIsUsualForAWay(t *testing.T) {
	const ms = time.Millisecond
	start := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	at := start
	var u usualTime
	learn := func(minutes int, way func(minute int) time.Duration) {
		for m := range minutes {
			at = at.Add(time.Minute)
			u.learn(at, way(m))
		}
	}
	steady := func(way time.Duration) func(int) time.Duration {
		return func(m int) time.Duration { return way + time.Duration(m%3)*ms }
	}

	learn(4, steady(20*ms))
	if u.known() || u.added(500*ms) != 0 {
		t.Error("four values are enough to call something slow")
	}
	learn(120, steady(20*ms))
	if usual := u.at(0.5); usual < 20*ms || usual > 22*ms {
		t.Errorf("usual is %s, want about 21 ms", usual)
	}
	// One slow round, and a line that is slow for hours: it stays slow until it is as before.
	u.learn(at, 400*ms)
	learn(1, steady(20*ms))
	learn(11*60, steady(105*ms))
	if added := u.added(105 * ms); added < 80*ms {
		t.Errorf("after eleven slow hours a way of 105 ms counts as %s slower, want about 83 ms", added)
	}
	learn(5, steady(20*ms))
	if added := u.added(21 * ms); added != 0 {
		t.Errorf("a way as before counts as %s slower", added)
	}
	// Another provider for good: the new time is the usual one after half a day.
	learn(13*60, steady(105*ms))
	if added := u.added(106 * ms); added != 0 {
		t.Errorf("after thirteen hours the new way still counts as %s slower", added)
	}
	if len(u.kept) > usualKept {
		t.Errorf("it keeps %d values, want at most %d", len(u.kept), usualKept)
	}

	// A radio link is never the same twice. It is slow only outside of its own range.
	u = usualTime{}
	learn(600, func(m int) time.Duration { return time.Duration(30+(m*37)%70) * ms })
	if u.added(95*ms) != 0 || u.added(190*ms) < 80*ms {
		t.Errorf("a way between 30 and 100 ms: 95 ms is %s slower, 190 ms is %s slower", u.added(95*ms), u.added(190*ms))
	}
}
