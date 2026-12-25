// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"slices"
	"time"

	"github.com/ctlplne/probectl/internal/alert"
)

// usualTime learns how long the way of one measurement usually takes, there and back. It keeps a
// value every ten minutes for half a day. A time far above them teaches it nothing: otherwise a slow
// line would be the usual one after an hour. When everything has been slow for half a day, such as
// after a move to another provider, that is the usual time from then on.
type usualTime struct {
	kept      []float32 // milliseconds, in the order in which they were measured
	last      time.Time // when the newest of them was
	slowSince time.Time // since when every value is far above them
}

const (
	usualEvery = 10 * time.Minute
	usualKept  = 72
	usualFirst = 5 // kept one after the other, so that a new test soon knows
	// slowerBy is how much longer than usual a way must take to count as slow.
	slowerBy = alert.SlowerMillis * time.Millisecond
)

// learn takes one more value into account.
func (u *usualTime) learn(at time.Time, way time.Duration) {
	if u.added(way) >= slowerBy {
		if u.slowSince.IsZero() {
			u.slowSince = at
		}
		if at.Sub(u.slowSince) < usualKept*usualEvery {
			return
		}
		u.kept = nil
	}
	u.slowSince = time.Time{}
	u.keep(at, way)
}

// keep takes one more value into account, whatever it is.
func (u *usualTime) keep(at time.Time, way time.Duration) {
	if len(u.kept) >= usualFirst && at.Sub(u.last) < usualEvery {
		return
	}
	u.kept, u.last = append(u.kept, float32(way.Seconds()*1000)), at
	if len(u.kept) > usualKept {
		u.kept = slices.Delete(u.kept, 0, 1)
	}
}

// known says whether it has seen enough to tell what is usual.
func (u *usualTime) known() bool { return u != nil && len(u.kept) >= usualFirst }

// at is the time that a share of the kept values does not pass, or 0 while that is not known.
func (u *usualTime) at(share float64) time.Duration {
	if !u.known() {
		return 0
	}
	sorted := slices.Sorted(slices.Values(u.kept))
	return time.Duration(float64(sorted[int(share*float64(len(sorted)-1))]) * float64(time.Millisecond))
}

// added is how much longer a way takes than it usually does at the most. A way that is never the same
// twice, over a radio link for example, has to leave its own range before it counts as slow.
func (u *usualTime) added(way time.Duration) time.Duration {
	if !u.known() {
		return 0
	}
	return max(0, way-u.at(0.9))
}

// lately is what is remembered of one series besides its newest results.
type lately struct {
	way   usualTime // there and back
	whole usualTime // until the answer was complete, as the console shows it
	works bool
	since time.Time // since when it works or fails without a break, or when it was first seen here
	// changed says that the break itself was seen. Without it, since is only the earliest that is known.
	changed bool
}

func (l *lately) learn(rv ResultView) {
	switch {
	case l.since.IsZero():
		l.works, l.since = rv.Success, rv.ObservedAt
	case l.works != rv.Success:
		l.works, l.since, l.changed = rv.Success, rv.ObservedAt, true
	}
	if whole := latencyOf(rv); rv.Success && whole > 0 {
		l.whole.keep(rv.ObservedAt, time.Duration(whole*float64(time.Millisecond)))
	}
	if way := wayTime(rv); way > 0 {
		l.way.learn(rv.ObservedAt, way)
	}
}

func inMillis(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
