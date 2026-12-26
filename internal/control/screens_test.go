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

func TestTheReadsOfAScreenAreRecordedOnceAnHourWithTheirNumber(t *testing.T) {
	var reads screenReads
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	record := func(key string, at time.Duration, wantSince int, want bool) {
		t.Helper()
		since, due := reads.due(key, start.Add(at))
		if since != wantSince || due != want {
			t.Fatalf("%s after %s: %d reads since, due %v, want %d and %v", key, at, since, due, wantSince, want)
		}
	}
	record("a tests", 0, 0, true)
	record("a tests", time.Second, 0, true) // the first one could not be recorded, so this is still the first
	reads.recorded("a tests", start)
	for i := range 119 {
		record("a tests", time.Duration(i+1)*30*time.Second, 0, false)
	}
	record("a incidents", time.Minute, 0, true)
	record("a tests", time.Hour, 119, true)
	reads.recorded("a tests", start.Add(time.Hour))
	record("b tests", 26*time.Hour, 0, true)
	if len(reads.last) != 0 {
		t.Fatalf("screens that were switched off a day ago are still remembered: %v", reads.last)
	}
}

func TestACodeHasNoLetterThatSomebodyTakesForAnother(t *testing.T) {
	seen := map[rune]bool{}
	for range 200 {
		code, err := newScreenCode()
		if err != nil || len(code) != screenCodeLength {
			t.Fatalf("code %q, %v", code, err)
		}
		for _, c := range code {
			seen[c] = true
		}
	}
	for _, c := range "01IO" {
		if seen[c] {
			t.Errorf("a code has %q in it", c)
		}
	}
	if len(screenCodeLetters) != 32 || len(seen) != 32 {
		t.Errorf("%d letters in use of %d, want 32 of 32: a remainder would make some more likely", len(seen), len(screenCodeLetters))
	}
}
