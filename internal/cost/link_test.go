// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import "testing"

func TestALinksBillIsForWhatItUsesOrCommitsTo(t *testing.T) {
	terms := LinkTerms{PricePerMbps: 0.5, CommitMbps: 1000, MonthlyFee: 100}
	for used, want := range map[float64]LinkBill{
		0:    {BilledMbps: 1000, Cost: 600, UnusedCost: 500},
		300:  {UsedMbps: 300, BilledMbps: 1000, Cost: 600, UnusedCost: 350, PerMbps: 2},
		1500: {UsedMbps: 1500, BilledMbps: 1500, Cost: 850, PerMbps: 850.0 / 1500},
	} {
		if got := terms.Bill(used); got != want {
			t.Errorf("%v Mbps cost %+v, want %+v", used, got, want)
		}
	}
}
