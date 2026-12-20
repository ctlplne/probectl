// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import "time"

// RestoredFlow is one UTC hour of a tenant's stored flow volume between two
// addresses, read back from the flow store after a restart (FX-48, F41).
type RestoredFlow struct {
	Src   string
	Dst   string
	Hour  time.Time
	Bytes uint64
}

// Restoration rebuilds one tenant's month-to-date totals from stored flows.
// It folds flows into a private accumulator as they are read, so a large
// month never sits in memory as rows, and Commit swaps the result in whole.
type Restoration struct {
	e       *Engine
	tenant  string
	before  time.Time
	mapper  *Mapper
	budgets []Budget
	r       *tenantCost
	counted int
}

// EnableRestore fixes the engine's handover at its clock, before it counts
// its first flow: from then on live flows dated before the handover are left
// to the flow store, which a restore reads. It returns the handover; a later
// call keeps the first. Call it only when restores will run.
func (e *Engine) EnableRestore() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handover.IsZero() {
		e.handover = e.clock().UTC()
	}
	return e.handover
}

// BeginRestore opens a rebuild of tenant's totals from stored flows dated
// from the start of the handover's UTC month up to the handover, the span it
// returns. ok is false when restores are not enabled.
func (e *Engine) BeginRestore(tenant string) (x *Restoration, from, before time.Time, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handover.IsZero() {
		return nil, time.Time{}, time.Time{}, false
	}
	before = e.handover
	from = time.Date(before.Year(), before.Month(), 1, 0, 0, 0, 0, time.UTC)
	mapper, budgets := e.rulesFor(tenant)
	r := newTenantCost()
	r.month = before.Format("2006-01")
	return &Restoration{e: e, tenant: tenant, before: before, mapper: mapper, budgets: budgets, r: r}, from, before, true
}

// Add folds one stored flow into the rebuild. A flow dated at or after the
// handover is live traffic and is left out.
func (x *Restoration) Add(f RestoredFlow) {
	at := f.Hour.UTC()
	if f.Src == "" || f.Dst == "" || f.Bytes == 0 || !at.Before(x.before) {
		return
	}
	usd, service, team := x.e.fold(x.r, x.mapper, FlowSample{Src: f.Src, Dst: f.Dst, Bytes: f.Bytes, At: at})
	if x.r.dataSince.IsZero() || at.Before(x.r.dataSince) {
		x.r.dataSince = at
	}
	if sameBudgetMonth(at, x.before) {
		for _, b := range x.budgets {
			if budgetHits(b, service, team) {
				x.r.monthUSD[b.Key()] += usd
			}
		}
	}
	x.counted++
}

// Commit replaces the tenant's restored totals with this rebuild and returns
// how many stored flows it counted. It never raises a budget signal: the
// next live flow against a budget judges the whole month, and the export gate
// keeps a breach exported before the restart from being exported again.
func (x *Restoration) Commit() int {
	x.e.mu.Lock()
	defer x.e.mu.Unlock()
	x.e.tenant(x.tenant).restored = x.r
	return x.counted
}
