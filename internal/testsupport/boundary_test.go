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

func TestUntilClearWaitsOnlyNearABoundary(t *testing.T) {
	hour := time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		at     time.Time
		period time.Duration
		want   time.Duration
	}{
		{hour, time.Hour, 0},
		{hour.Add(-time.Second), time.Hour, 2 * time.Second},
		{hour.Add(-3 * time.Minute), time.Hour, 0},
		{hour.Add(-time.Second), 24 * time.Hour, 0},
		{time.Date(2026, 12, 23, 23, 58, 0, 0, time.UTC), 24 * time.Hour, 2*time.Minute + time.Second},
		{hour.Add(-19 * time.Second), time.Minute, 20 * time.Second},
		{hour.Add(-20 * time.Second), time.Minute, 0},
	} {
		if got := untilClear(c.at, c.period); got != c.want {
			t.Errorf("at %s, before a new %s: waits %s, want %s", c.at, c.period, got, c.want)
		}
	}
}
