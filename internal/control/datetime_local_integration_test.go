// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"fmt"
	"time"
)

// datetimeLocalUTC is the value a browser holds in a datetime-local input for
// t in UTC, the incident window picker's zone when no time zone is set.
// Chromium serializes the shortest form, and Playwright's fill must match it.
func datetimeLocalUTC(t time.Time) string {
	t = t.UTC()
	ms := t.Nanosecond() / int(time.Millisecond)
	switch {
	case ms != 0:
		return t.Format("2006-01-02T15:04:05") + fmt.Sprintf(".%03d", ms)
	case t.Second() != 0:
		return t.Format("2006-01-02T15:04:05")
	default:
		return t.Format("2006-01-02T15:04")
	}
}

// ceilMillisecond rounds t up to a whole millisecond.
func ceilMillisecond(t time.Time) time.Time {
	if r := t.Truncate(time.Millisecond); !r.Equal(t) {
		return r.Add(time.Millisecond)
	}
	return t
}
