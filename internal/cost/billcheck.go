// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import "time"

// BillCheck is one month's bill beside the same month's measured traffic.
type BillCheck struct {
	Bill
	MonthName string      `json:"month"`
	Classes   []BillClass `json:"classes"`
	// MeasuredFrom and MeasuredUntil are the first and the last hour of stored
	// flows behind the measured side. A bill for a whole month beside a week of
	// flows differs for that reason alone.
	MeasuredFrom  time.Time `json:"measured_from,omitzero"`
	MeasuredUntil time.Time `json:"measured_until,omitzero"`
	ZonesMapped   bool      `json:"zones_mapped"`
	PricingSource string    `json:"pricing_source,omitempty"`
}

// BillClass compares one traffic class. The differences are billed minus
// measured. Costs compare only when the bill is in the price table's dollars.
type BillClass struct {
	Class          TrafficClass `json:"class"`
	BilledGB       float64      `json:"billed_gb"`
	BilledCost     float64      `json:"billed_cost"`
	MeasuredGB     float64      `json:"measured_gb"`
	MeasuredCost   *float64     `json:"measured_cost,omitempty"`
	DifferenceGB   float64      `json:"difference_gb"`
	DifferenceCost *float64     `json:"difference_cost,omitempty"`
	BilledPerGB    *float64     `json:"billed_per_gb,omitempty"`
	ListPerGB      *float64     `json:"list_per_gb,omitempty"`
	// BothEndsBilled marks a class whose bill counts each transfer twice, once at
	// each end, so that its gigabytes are twice the traffic.
	BothEndsBilled bool `json:"both_ends_billed,omitempty"`
}

// MonthEstimate prices one month of a tenant's stored flows apart from the
// tenant's live totals.
type MonthEstimate struct {
	x    Restoration
	last time.Time
}

// BeginMonth opens an estimate of the UTC month that at falls in, and returns the
// span to read: up to the month's end or now, whichever is first.
func (e *Engine) BeginMonth(tenant string, at time.Time) (m *MonthEstimate, from, before time.Time) {
	from = time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
	before = from.AddDate(0, 1, 0)
	e.mu.Lock()
	defer e.mu.Unlock()
	if now := e.clock().UTC(); now.Before(before) {
		before = now
	}
	mapper, _ := e.rulesFor(tenant)
	return &MonthEstimate{x: Restoration{e: e, tenant: tenant, before: before, mapper: mapper, r: newTenantCost()}}, from, before
}

// Add folds one stored flow into the estimate.
func (m *MonthEstimate) Add(f RestoredFlow) {
	counted := m.x.counted
	m.x.Add(f)
	if m.x.counted > counted && f.Hour.After(m.last) {
		m.last = f.Hour.UTC()
	}
}

// Compare sets the bill beside what was added.
func (m *MonthEstimate) Compare(bill Bill) BillCheck {
	prices := m.x.e.prices
	out := BillCheck{Bill: bill, MonthName: bill.Month.Format("2006-01"), MeasuredFrom: m.x.r.dataSince, MeasuredUntil: m.last,
		ZonesMapped: m.x.mapper.ZonesConfigured()}
	if prices != nil {
		out.PricingSource = prices.Source
	}
	for _, class := range []TrafficClass{ClassInternet, ClassInterRegion, ClassInterAZ} {
		billed, measured := bill.Classes[class], Agg{}
		if sum := m.x.r.byClass[class]; sum != nil {
			measured = *sum
		}
		row := BillClass{Class: class, BilledGB: billed.GB, BilledCost: billed.Cost, MeasuredGB: float64(measured.Bytes) / bytesPerGiB,
			BothEndsBilled: class == ClassInterAZ && bill.Provider == "aws" && billed.GB > 0}
		row.DifferenceGB = row.BilledGB - row.MeasuredGB
		if billed.GB > 0 {
			rate := billed.Cost / billed.GB
			row.BilledPerGB = &rate
		}
		if prices != nil {
			list, cost := prices.PerGiB[class], measured.USD
			row.ListPerGB, row.MeasuredCost = &list, &cost
			if bill.Currency == "USD" {
				difference := billed.Cost - cost
				row.DifferenceCost = &difference
			}
		}
		out.Classes = append(out.Classes, row)
	}
	return out
}
