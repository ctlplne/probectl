// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

import (
	"strings"
	"testing"
	"time"
)

func ruleByID(results []RuleResult) map[string]RuleResult {
	out := map[string]RuleResult{}
	for _, r := range results {
		out[r.RuleID] = r
	}
	return out
}

// TestRestoreKeepsAViolationAcrossARestart (FX-48, F43): after a restart, a
// violation and the coverage seen before it are rebuilt from stored flows;
// the rebuild raises no signal; a flow-plane observation dated before the
// handover (a replayed backlog) is left to the store, while eBPF still counts
// live; live and restored counts add; and a second pass replaces the first.
func TestRestoreKeepsAViolationAcrossARestart(t *testing.T) {
	e := testEngine(t)
	e.clock = func() time.Time { return cT }
	if _, _, _, ok := e.BeginRestore("t1"); ok {
		t.Fatal("a restore began before restores were enabled")
	}
	if h := e.EnableRestore(); !h.Equal(cT) {
		t.Fatalf("handover = %v", h)
	}
	if sigs := e.Observe("t1", FlowObs{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Source: "flow", At: cT.Add(-time.Second)}); len(sigs) != 0 {
		t.Fatalf("a flow dated before the handover counted live: %+v", sigs)
	}
	if sigs := e.Observe("t1", FlowObs{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 22, Source: "ebpf", At: cT.Add(-time.Second)}); len(sigs) != 1 {
		t.Fatalf("an eBPF violation was left out: %+v", sigs)
	}

	x, from, before, ok := e.BeginRestore("t1")
	if !ok || !before.Equal(cT) || !from.Equal(cT.Add(-30*24*time.Hour)) {
		t.Fatalf("span = %v..%v (%v)", from, before, ok)
	}
	stored := []StoredConversation{
		{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Flows: 3, Bytes: 3000, First: cT.Add(-48 * time.Hour), Last: cT.Add(-47 * time.Hour)},
		{Src: "192.0.2.7", Dst: "10.10.2.9", DstPort: 443, Flows: 2, Bytes: 80, First: cT.Add(-5 * time.Hour), Last: cT.Add(-time.Hour)},
		{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Flows: 9, Bytes: 9, First: cT, Last: cT}, // live traffic
	}
	for _, c := range stored {
		x.Add(c)
	}
	if n := x.Commit(); n != 2 {
		t.Fatalf("counted %d conversations, want 2", n)
	}
	results, coverage := e.Snapshot("t1")
	byID := ruleByID(results)
	corp := byID["corp-to-cde"]
	if corp.Verdict != VerdictViolation || corp.Violations != 4 || corp.FirstViolated == nil ||
		!corp.FirstViolated.Equal(cT.Add(-48*time.Hour)) || len(corp.Samples) != 2 {
		t.Fatalf("corp-to-cde = %+v; want 3 restored and 1 live eBPF violation", corp)
	}
	if corp.Samples[0].Flows != 3 || corp.Samples[0].Bytes != 3000 || corp.Samples[1].Flows != 0 {
		t.Fatalf("samples = %+v; the rebuilt sample must say how many flows it stands for", corp.Samples)
	}
	if dmz := byID["dmz-to-cde-db"]; dmz.Verdict != VerdictObservedClean || dmz.ObservedPairs != 2 {
		t.Fatalf("dmz-to-cde-db = %+v", dmz)
	}
	if !coverage.FlowObserved || !coverage.EBPFObserved || coverage.Observations != 6 ||
		!coverage.FirstSample.Equal(cT.Add(-48*time.Hour)) {
		t.Fatalf("coverage = %+v", coverage)
	}
	if note := strings.Join(coverage.Notes, "\n"); !strings.Contains(note, "rebuilt from the flow store") {
		t.Fatalf("coverage does not say what was rebuilt: %q", note)
	}

	// The second pass replaces the first; the other tenant saw nothing.
	x, _, _, _ = e.BeginRestore("t1")
	x.Add(stored[0])
	x.Commit()
	if corp := ruleByID(e.Results("t1"))["corp-to-cde"]; corp.Violations != 4 {
		t.Fatalf("after the second pass corp-to-cde = %+v", corp)
	}
	for _, r := range e.Results("t2") {
		if r.Verdict != VerdictNotObserved {
			t.Fatalf("CROSS-TENANT VERDICT: %+v", r)
		}
	}
}

// TestRestoreOnATenantBoundEngineNeedsTheTenantsPolicy: on a tenant-bound
// engine a tenant with no policy of its own rebuilds nothing, as it observes
// nothing.
func TestRestoreOnATenantBoundEngineNeedsTheTenantsPolicy(t *testing.T) {
	p, err := ParsePolicy([]byte(pciPolicy))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewTenantEngine(map[string][]Policy{"t1": {p}})
	if err != nil {
		t.Fatal(err)
	}
	e.clock = func() time.Time { return cT }
	if !e.HasPolicies() || NewEngine(nil).HasPolicies() {
		t.Fatal("HasPolicies does not tell a configured engine from an empty one")
	}
	e.EnableRestore()
	x, _, _, ok := e.BeginRestore("t1")
	if !ok {
		t.Fatal("a tenant with a policy could not be restored")
	}
	x.Add(StoredConversation{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Flows: 1, First: cT.Add(-time.Hour), Last: cT.Add(-time.Hour)})
	x.Commit()
	if corp := ruleByID(e.Results("t1"))["corp-to-cde"]; corp.Violations != 1 {
		t.Fatalf("t1 corp-to-cde = %+v", corp)
	}
	if _, _, _, ok := e.BeginRestore("t2"); ok {
		t.Fatal("a tenant without a policy began a restore")
	}
}
