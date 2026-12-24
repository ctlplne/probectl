// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package testsupport

import (
	"testing"
	"time"
)

// boundaryMargin is longer than a test needs between seeding a window and reading it
// back through a browser on a busy machine. Of a short period, a third is enough.
const boundaryMargin = 3 * time.Minute

// ClearOfBoundary returns when the next whole period (a minute, an hour, or a day in
// UTC) is far enough away: three minutes, or a third of a shorter period. A test that
// seeds "the last complete hour" and then asks a server for it is answered for another
// hour when the clock passes the boundary in between.
func ClearOfBoundary(t testing.TB, period time.Duration) {
	t.Helper()
	if wait := untilClear(time.Now(), period); wait > 0 {
		t.Logf("waiting %s: a new %s is about to begin", wait.Round(time.Second), period)
		time.Sleep(wait)
	}
}

func untilClear(now time.Time, period time.Duration) time.Duration {
	next := now.UTC().Truncate(period).Add(period)
	if left := next.Sub(now); left < min(boundaryMargin, period/3) {
		return left + time.Second
	}
	return 0
}
