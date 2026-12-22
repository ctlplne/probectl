// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import "testing"

func TestParseSourceReadsTheBrokersPosition(t *testing.T) {
	for id, want := range map[string]struct {
		identity, lane string
		position       int64
		timed          bool
	}{
		"kafka:results:3:42@1766400000000": {"kafka:results:3:42", "kafka:results:3", 42, true},
		"kafka:results:3:42":               {"kafka:results:3:42", "kafka:results:3", 42, false},
		"nats:FLOWS:7@1766400000000":       {"nats:FLOWS:7", "nats:FLOWS", 7, true},
		"kafka:results:-1":                 {"kafka:results:-1", "", 0, false},
		"nats:7":                           {"nats:7", "", 0, false},
		"ai.ask:12":                        {"ai.ask:12", "", 0, false},
		"answer@home":                      {"answer@home", "", 0, false},
	} {
		got := parseSource(id)
		lane, position := "", int64(0)
		if got.lane != nil {
			lane, position = *got.lane, *got.position
		}
		if got.identity != want.identity || lane != want.lane || position != want.position || (got.at != nil) != want.timed {
			t.Errorf("%s = %q %q %d timed %t, want %+v", id, got.identity, lane, position, got.at != nil, want)
		}
	}
}
