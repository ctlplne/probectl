// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package compliance

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func authored(t *testing.T, name, from, to string, ports ...uint16) Policy {
	t.Helper()
	p, err := ValidateAuthored(Policy{Name: name,
		Zones: []Zone{{Name: "office", CIDRs: []string{"10.20.0.0/16"}}, {Name: "vault", CIDRs: []string{"10.10.0.0/16"}}},
		Rules: []Rule{{ID: "keep-out", From: from, To: to, Ports: ports}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A tenant's own policy judges its traffic from the moment it is declared, and its
// past traffic from the flow store; it never touches another tenant, and an edit
// starts its verdicts anew.
func TestTenantPoliciesJudgeOnlyTheirTenant(t *testing.T) {
	now := cT
	e, err := NewTenantEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	e.clock = func() time.Time { return now }
	e.EnableRestore()
	call := FlowObs{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Source: "flow", At: now}
	if sigs := e.Observe("t1", call); len(sigs) != 0 || len(e.Results("t1")) != 0 {
		t.Fatal("a tenant without a policy was judged")
	}
	if e.SetTenantPolicies("", nil) || e.SetTenantPolicies("t1", nil) {
		t.Fatal("nothing changed, and it was reported as a change")
	}

	now = now.Add(time.Hour)
	policy := authored(t, "vault", "office", "vault", 443)
	if !e.SetTenantPolicies("t1", []Policy{policy}) || e.SetTenantPolicies("t1", []Policy{policy}) || e.PolicyVersion("t1") != 1 {
		t.Fatalf("the change was not seen once (version %d)", e.PolicyVersion("t1"))
	}
	x, from, before, ok := e.BeginRestore("t1")
	if !ok || !before.Equal(now) || !from.Equal(now.Add(-restoreLookback)) {
		t.Fatalf("the rebuild reads %v to %v (%v), want 30 days up to the declaration", from, before, ok)
	}
	if sigs := e.Observe("t1", call); len(sigs) != 0 {
		t.Fatal("a flow from before the declaration counted live; the rebuild counts it too")
	}
	x.Add(StoredConversation{Src: call.Src, Dst: call.Dst, DstPort: 443, Flows: 2, First: call.At, Last: call.At})
	x.Commit()
	call.At = now.Add(time.Minute)
	if sigs := e.Observe("t1", call); len(sigs) != 1 || sigs[0].TenantID != "t1" {
		t.Fatalf("a live violation raised %+v", sigs)
	}
	if got := e.Results("t1"); len(got) != 1 || got[0].Policy != "vault" || got[0].Verdict != VerdictViolation || got[0].Violations != 3 {
		t.Fatalf("verdicts = %+v; want two stored and one live violation", got)
	}
	if sigs := e.Observe("t2", call); len(sigs) != 0 || len(e.Results("t2")) != 0 || len(e.PoliciesFor("t2")) != 0 {
		t.Fatal("CROSS-TENANT VERDICT: another tenant was judged by t1's policy")
	}

	// A rebuild that began under the old text must not land on the new one.
	stale, _, _, _ := e.BeginRestore("t1")
	stale.Add(StoredConversation{Src: call.Src, Dst: call.Dst, DstPort: 443, Flows: 5, First: cT, Last: cT})
	now = now.Add(time.Hour)
	e.SetTenantPolicies("t1", []Policy{authored(t, "vault", "office", "vault", 22)})
	if stale.Commit() != 0 {
		t.Fatal("a rebuild under the old policy was kept")
	}
	if got := e.Results("t1"); got[0].Verdict != VerdictNotObserved || got[0].Violations != 0 {
		t.Fatalf("after an edit the verdict still counts the old rule: %+v", got)
	}
	e.SetTenantPolicies("t1", nil)
	if _, _, _, ok := e.BeginRestore("t1"); ok || len(e.Results("t1")) != 0 {
		t.Fatal("a deleted policy is still checked")
	}
}

// Without stored flows, a change drops only what the changed policy had counted,
// and the deployment's own policy keeps its verdicts beside the tenant's.
func TestTenantPolicyChangeWithoutStoredFlowsKeepsTheOthers(t *testing.T) {
	e := testEngine(t)
	e.SetTenantPolicies("t1", []Policy{authored(t, "keep", "office", "vault"), authored(t, "edit", "office", "vault")})
	e.Observe("t1", FlowObs{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Source: "flow", At: cT})
	e.SetTenantPolicies("t1", []Policy{authored(t, "keep", "office", "vault"), authored(t, "edit", "vault", "office")})
	verdicts := map[string]Verdict{}
	for _, r := range e.Results("t1") {
		verdicts[r.Policy+"/"+r.RuleID] = r.Verdict
	}
	want := map[string]Verdict{"pci-segmentation/corp-to-cde": VerdictViolation, "pci-segmentation/dmz-to-cde-db": VerdictNotObserved,
		"keep/keep-out": VerdictViolation, "edit/keep-out": VerdictNotObserved}
	if fmt.Sprint(verdicts) != fmt.Sprint(want) {
		t.Fatalf("verdicts = %v, want %v", verdicts, want)
	}
	if names := e.DeploymentPolicies("t1"); !names["pci-segmentation"] || names["keep"] {
		t.Fatalf("deployment policies = %v", names)
	}
}

func TestValidateAuthoredRefusesWhatCannotBeChecked(t *testing.T) {
	base := func() Policy { return authored(t, "vault", "office", "vault") }
	for name, edit := range map[string]func(*Policy){
		"lower-case letters":   func(p *Policy) { p.Name = "Vault 1" },
		"at most 100 zones":    func(p *Policy) { p.Zones = make([]Zone, maxAuthoredZones+1) },
		"at most 1000 address": func(p *Policy) { p.Zones[0].CIDRs = make([]string, maxAuthoredCIDRs+1) },
		"zone name is at most": func(p *Policy) { p.Zones[0].Name = "office\nvault" },
		"rule's texts":         func(p *Policy) { p.Rules[0].Description = strings.Repeat("x", maxAuthoredText+1) },
		"framework mapping":    func(p *Policy) { p.Rules[0].Frameworks = map[string]string{"": "1.3"} },
		"no '/'":               func(p *Policy) { p.Zones[0].CIDRs = []string{"10.20.0.0"} },
		"name declared zones":  func(p *Policy) { p.Rules[0].To = "elsewhere" },
		"declares no rules":    func(p *Policy) { p.Rules = nil },
	} {
		p := base()
		edit(&p)
		if _, err := ValidateAuthored(p); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("error = %v, want %q", err, name)
		}
	}
}
