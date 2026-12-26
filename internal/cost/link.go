// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

// LinkQuantile is the use of a link that carriers bill: what it passed for only 5% of the
// month.
const LinkQuantile = 0.95

// LinkTerms is what a transit provider, a peer or an exchange charges for a link a month.
type LinkTerms struct {
	PricePerMbps float64 `json:"price_per_mbps"`
	// CommitMbps is paid for whether it is used or not.
	CommitMbps float64 `json:"commit_mbps"`
	// MonthlyFee comes on top, such as for a port or a cross-connect.
	MonthlyFee float64 `json:"monthly_fee"`
}

// LinkBill is what a use of so many Mbps comes to.
type LinkBill struct {
	UsedMbps   float64 `json:"used_mbps"`
	BilledMbps float64 `json:"billed_mbps"`
	Cost       float64 `json:"cost"`
	// UnusedCost is the part of Cost that was paid for a commit that nobody used.
	UnusedCost float64 `json:"unused_cost"`
	// PerMbps is what each Mbps that was used really cost. 0 when next to nothing was used:
	// a spare line would come to a fortune for each.
	PerMbps float64 `json:"cost_per_mbps"`
}

// Bill says what a month with this use costs.
func (t LinkTerms) Bill(usedMbps float64) LinkBill {
	bill := LinkBill{UsedMbps: usedMbps, BilledMbps: max(usedMbps, t.CommitMbps)}
	bill.Cost = bill.BilledMbps*t.PricePerMbps + t.MonthlyFee
	bill.UnusedCost = (bill.BilledMbps - bill.UsedMbps) * t.PricePerMbps
	if usedMbps >= 0.05 {
		bill.PerMbps = bill.Cost / usedMbps
	}
	return bill
}
