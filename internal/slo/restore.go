// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import "time"

// History restore (FX-48, F42). The engine keeps its minute buckets in
// memory, so a restart used to empty every error budget for a whole window.
// The pipeline already writes one probectl_probe_success sample per result to
// the metric store, so a restart rebuilds each window from there: the
// rebuild-from-source rule of the volatile-stores ADR, not a second copy.
//
// Each SLO's first restore fixes a handover minute. Minutes before it are
// counted from the store only, minutes from it on are counted live only. A
// minute the engine counted live before the restore keeps whichever count saw
// more results: the store holds every result the engine sees, so a minute is
// never counted twice, and running the restore again only fills in results
// that reached the store late.

// RestoredMinute is one minute of an SLO's results read back from the metric
// store: how many results there were and how many succeeded.
type RestoredMinute struct {
	Minute      time.Time
	Good, Total uint64
}

// RestoreWindow is the span one SLO's history read covers: from its budget
// window's start up to its handover. The first call fixes the handover at the
// engine's clock, to the millisecond, and clears what this process counted
// live for the SLO so far: every one of those results is in the metric store,
// or reaches it through the pipeline, so the restore counts it once. From then
// on, live results dated before the handover are left to the store; later
// calls (the later passes) keep the handover. ok is false for an SLO the
// tenant does not have.
func (e *Engine) RestoreWindow(tenant, name string) (from, before time.Time, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	def, found := e.definitionLocked(tenant, name)
	if !found {
		return time.Time{}, time.Time{}, false
	}
	st := e.state(tenant, name)
	if st.handover.IsZero() {
		st.handover = e.clock().UTC().Truncate(time.Millisecond)
		for _, b := range st.buckets {
			b.good, b.total = 0, 0
		}
		st.dataSince = time.Time{} // set again by a restored minute or the next live result
	}
	return st.handover.Add(-def.Window), st.handover, true
}

// Restore replaces def's restored minutes, for an SLO of tenant, with minutes
// read from the metric store up to before, the handover RestoreWindow gave.
// Each call replaces the last, so reading again never counts a result twice.
// It never evaluates the burn ladder, so a restart does not page for a burn
// that is over; the next live result evaluates the whole window. A definition
// whose selector changed since the read, or a read for another handover,
// restores nothing. It returns how many minutes it restored.
func (e *Engine) Restore(tenant string, def SLO, before time.Time, minutes []RestoredMinute) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, found := e.definitionLocked(tenant, def.Name)
	if !found || !current.sameSelector(def) {
		return 0
	}
	st := e.tenants[tenant][def.Name]
	if st == nil || st.handover.IsZero() || !st.handover.Equal(before.UTC()) {
		return 0
	}
	now := e.clock()
	oldest := now.Add(-current.Window).UTC().Truncate(time.Minute).Unix()
	for _, b := range st.buckets {
		b.restoredGood, b.restoredTotal = 0, 0
	}
	restored := 0
	for _, m := range minutes {
		minute := m.Minute.UTC().Truncate(time.Minute)
		key := minute.Unix()
		if key < oldest || !minute.Before(st.handover) || m.Total == 0 || m.Good > m.Total {
			continue
		}
		b := st.buckets[key]
		if b == nil {
			b = &minuteBucket{}
			st.buckets[key] = b
		}
		b.restoredGood, b.restoredTotal = m.Good, m.Total
		if st.dataSince.IsZero() || minute.Before(st.dataSince) {
			st.dataSince = minute
		}
		restored++
	}
	st.prune(current.Window, now)
	return restored
}

// definitionLocked finds one of tenant's definitions by name. The caller
// holds e.mu.
func (e *Engine) definitionLocked(tenant, name string) (SLO, bool) {
	for _, s := range e.definitionsFor(tenant) {
		if s.Name == name {
			return s, true
		}
	}
	return SLO{}, false
}
