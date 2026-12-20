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
// window's start up to the minute live counting took over. Before the first
// restore that is the current minute; afterwards every pass reads the same
// span. ok is false for an SLO the tenant does not have.
func (e *Engine) RestoreWindow(tenant, name string) (from, before time.Time, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	def, found := e.definitionLocked(tenant, name)
	if !found {
		return time.Time{}, time.Time{}, false
	}
	before = e.clock().UTC().Truncate(time.Minute)
	if st := e.tenants[tenant][name]; st != nil && st.restoredBefore != 0 {
		before = time.Unix(st.restoredBefore, 0).UTC()
	}
	return before.Add(-def.Window), before, true
}

// Restore merges minutes read for def, an SLO of tenant, into its window.
// before is the handover minute RestoreWindow gave for the read. It never
// evaluates the burn ladder, so a restart does not page for a burn that is
// over; the next live result evaluates the whole window. A definition whose
// selector changed since the read, or a read for another handover minute,
// merges nothing. It returns how many minutes it changed.
func (e *Engine) Restore(tenant string, def SLO, before time.Time, minutes []RestoredMinute) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, found := e.definitionLocked(tenant, def.Name)
	if !found || !current.sameSelector(def) {
		return 0
	}
	handover := before.UTC().Truncate(time.Minute).Unix()
	if st := e.tenants[tenant][def.Name]; st != nil && st.restoredBefore != 0 && st.restoredBefore != handover {
		return 0
	}
	now := e.clock()
	oldest := now.Add(-current.Window).UTC().Truncate(time.Minute).Unix()
	var st *sloState
	changed := 0
	for _, m := range minutes {
		minute := m.Minute.UTC().Truncate(time.Minute)
		key := minute.Unix()
		if key < oldest || key >= handover || m.Total == 0 || m.Good > m.Total {
			continue
		}
		if st == nil {
			st = e.state(tenant, def.Name)
			st.restoredBefore = handover
		}
		if b := st.buckets[key]; b != nil && b.total >= m.Total {
			continue
		}
		st.buckets[key] = &minuteBucket{good: m.Good, total: m.Total}
		if minute.Before(st.dataSince) {
			st.dataSince = minute
		}
		changed++
	}
	if st != nil {
		st.prune(current.Window, now)
	}
	return changed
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
