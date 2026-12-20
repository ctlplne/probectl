// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

import (
	"slices"
	"time"
)

// restoreLookback is how far back a restore reads stored flows (FX-48, F43).
const restoreLookback = 30 * 24 * time.Hour

// StoredConversation is one tenant's stored flow records between two
// addresses on one destination port, read back from the flow store after a
// restart: how many records, their bytes, and when the first and last were
// seen.
type StoredConversation struct {
	Src     string
	Dst     string
	DstPort uint16
	Flows   uint64
	Bytes   uint64
	First   time.Time
	Last    time.Time
}

// Restoration rebuilds one tenant's segmentation state from stored flows into
// a private state, which Commit swaps in whole.
type Restoration struct {
	e        *Engine
	tenant   string
	before   time.Time
	selected []Policy
	r        *tenantState
	counted  int
}

// EnableRestore fixes the engine's handover at its clock, before it counts
// its first observation: from then on flow-plane observations dated before
// the handover are left to the flow store, which a restore reads. eBPF
// observations always count live, because the stores keep no addresses for
// them. It returns the handover; a later call keeps the first. Call it only
// when restores will run.
func (e *Engine) EnableRestore() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handover.IsZero() {
		e.handover = e.clock().UTC()
	}
	return e.handover
}

// HasPolicies reports whether any segmentation policy is configured, for any
// tenant: without one there is nothing to rebuild.
func (e *Engine) HasPolicies() bool {
	return len(e.policies) > 0 || len(e.tenantPolicies) > 0
}

// BeginRestore opens a rebuild of tenant's state from stored flows dated up
// to 30 days before the handover and up to it, the span it returns. ok is
// false when restores are not enabled or the tenant has no policy to judge
// its flows by.
func (e *Engine) BeginRestore(tenant string) (x *Restoration, from, before time.Time, ok bool) {
	selected := e.policiesFor(tenant)
	if len(selected) == 0 {
		return nil, time.Time{}, time.Time{}, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handover.IsZero() {
		return nil, time.Time{}, time.Time{}, false
	}
	before = e.handover
	r := &tenantState{rules: map[string]*ruleState{}, zonesSeen: map[string]bool{}}
	return &Restoration{e: e, tenant: tenant, before: before, selected: selected, r: r}, before.Add(-restoreLookback), before, true
}

// Add folds one stored conversation into the rebuild. Records dated at or
// after the handover are live traffic and are left out.
func (x *Restoration) Add(c StoredConversation) {
	if c.Src == "" || c.Dst == "" || c.Flows == 0 || !c.First.Before(x.before) {
		return
	}
	f := FlowObs{Src: c.Src, Dst: c.Dst, DstPort: c.DstPort, Bytes: c.Bytes, Source: "flow", At: c.First.UTC()}
	x.e.apply(x.r, x.selected, f, c.Flows, c.Last.UTC(), true)
	x.counted++
}

// Commit replaces the tenant's restored state with this rebuild and returns
// how many conversations it counted. It never raises a signal: the next live
// violation judges its rule, and the export gate keeps a violation exported
// before the restart from being exported again.
func (x *Restoration) Commit() int {
	x.e.mu.Lock()
	defer x.e.mu.Unlock()
	x.e.tenant(x.tenant).restored = x.r
	return x.counted
}

// viewLocked is the tenant's live state with what a restore rebuilt added;
// the live state itself when nothing was restored. The caller holds e.mu.
func (e *Engine) viewLocked(tenant string) *tenantState {
	live := e.tenant(tenant)
	r := live.restored
	if r == nil {
		return live
	}
	v := &tenantState{
		rules: map[string]*ruleState{}, zonesSeen: map[string]bool{},
		flowSeen: r.flowSeen || live.flowSeen, ebpfSeen: r.ebpfSeen || live.ebpfSeen,
		count: r.count + live.count,
		first: earliest(r.first, live.first), last: latest(r.last, live.last),
	}
	for _, part := range []*tenantState{r, live} {
		for zone := range part.zonesSeen {
			v.zonesSeen[zone] = true
		}
		for key, st := range part.rules {
			v.rules[key] = mergeRuleState(v.rules[key], st)
		}
	}
	return v
}

// mergeRuleState adds b to a copy of a (nil a is empty): counts add, the
// violation span widens, and samples keep a's first, up to maxSamples.
func mergeRuleState(a, b *ruleState) *ruleState {
	out := &ruleState{}
	if a != nil {
		*out = *a
		out.samples = slices.Clone(a.samples)
	}
	out.violations += b.violations
	out.observedPairs += b.observedPairs
	out.first = earliest(out.first, b.first)
	out.last = latest(out.last, b.last)
	for _, sample := range b.samples {
		if len(out.samples) == maxSamples {
			break
		}
		out.samples = append(out.samples, sample)
	}
	return out
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
