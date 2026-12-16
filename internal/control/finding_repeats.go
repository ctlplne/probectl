// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"sync"
	"time"
)

const (
	tlsFindingRepeatEvery = time.Hour
	tlsFindingRepeatCap   = 50000
)

// findingRepeats admits a finding key once per interval. The key carries the
// tenant, so one tenant's findings never suppress another's. The map is
// bounded: past cap, keys older than the interval are dropped first, and if
// none are, the map is reset (a burst of new keys then re-admits once).
type findingRepeats struct {
	mu    sync.Mutex
	every time.Duration
	cap   int
	seen  map[string]time.Time
}

func newFindingRepeats(every time.Duration, capacity int) *findingRepeats {
	return &findingRepeats{every: every, cap: capacity, seen: map[string]time.Time{}}
}

func (f *findingRepeats) admit(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if at, ok := f.seen[key]; ok && now.Sub(at) < f.every {
		return false
	}
	if len(f.seen) >= f.cap {
		for k, at := range f.seen {
			if now.Sub(at) >= f.every {
				delete(f.seen, k)
			}
		}
		if len(f.seen) >= f.cap {
			f.seen = map[string]time.Time{}
		}
	}
	f.seen[key] = now
	return true
}
