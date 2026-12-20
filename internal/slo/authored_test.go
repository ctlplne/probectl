// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package slo

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const tenantA, tenantB = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b"

func authored(t *testing.T, tenant, doc string) SLO {
	t.Helper()
	s, _, err := ParseAuthored([]byte(doc), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseAuthoredBindsTheDocumentToTheTenant(t *testing.T) {
	s, canonical, err := ParseAuthored([]byte(checkoutSLO), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if s.TenantID != tenantA || !s.Authored || !strings.Contains(canonical, "tenant: "+tenantA) {
		t.Fatalf("the definition was not bound to its tenant: %+v\n%s", s, canonical)
	}
	again, err := Parse([]byte(canonical))
	if err != nil || again.Name != s.Name || again.TenantID != tenantA || again.Objective != s.Objective {
		t.Fatalf("the canonical document does not round-trip: %+v %v", again, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(checkoutSLO), &doc); err != nil {
		t.Fatal(err)
	}
	asJSON, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if fromJSON, _, err := ParseAuthored(asJSON, tenantA); err != nil || fromJSON.Name != s.Name {
		t.Fatalf("a JSON document was refused: %v", err)
	}
	for name, doc := range map[string]string{
		"another tenant's label": strings.Replace(checkoutSLO, "team: payments", "team: payments\n    tenant: "+tenantB, 1),
		"two documents":          checkoutSLO + "\n---\n" + checkoutSLO,
		"an upper-case name":     strings.Replace(checkoutSLO, "name: checkout-availability", "name: Checkout", 1),
		"an unknown field":       strings.Replace(checkoutSLO, "budgetingMethod: Occurrences", "budgetingMethod: Occurrences\n  alerting: loud", 1),
		"an empty document":      "",
		"an oversized document":  checkoutSLO + "# " + strings.Repeat("x", MaxAuthoredBytes),
	} {
		if _, _, err := ParseAuthored([]byte(doc), tenantA); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestTenantDefinitionsFeedAndShowOnlyTheirTenant(t *testing.T) {
	eng := NewEngine(nil).WithClock(func() time.Time { return sloT })
	eng.SetTenantDefinitions(tenantA, []SLO{authored(t, tenantA, checkoutSLO)})
	for i := range 60 {
		at := sloT.Add(-time.Duration(60-i) * time.Second)
		eng.ObserveResult(tenantA, "http", "checkout.acme.example", "", i%10 != 0, at)
		eng.ObserveResult(tenantB, "http", "checkout.acme.example", "", false, at)
	}
	a, b := eng.Statuses(tenantA), eng.Statuses(tenantB)
	if len(a) != 1 || a[0].Source != "tenant" || a[0].TotalEvents != 60 || a[0].Attainment != 0.9 {
		t.Fatalf("tenant A's own SLO = %+v", a)
	}
	if len(b) != 0 || len(eng.SLOsFor(tenantB)) != 0 {
		t.Fatalf("tenant B sees tenant A's SLO: %+v", b)
	}
}

func TestDeploymentDefinitionsWinANameAndEditsKeepOrResetState(t *testing.T) {
	file := parsed(t)
	eng := NewEngine([]SLO{file}).WithClock(func() time.Time { return sloT })
	if !eng.DeploymentSLONames(tenantA)["checkout-availability"] {
		t.Fatal("the deployment's name is not reserved")
	}
	clash := authored(t, tenantA, checkoutSLO)
	other := authored(t, tenantA, strings.Replace(checkoutSLO, "name: checkout-availability", "name: checkout-latency", 1))
	eng.SetTenantDefinitions(tenantA, []SLO{clash, other})
	statuses := eng.Statuses(tenantA)
	if len(statuses) != 2 || statuses[0].Source != "deployment" || statuses[1].Source != "tenant" {
		t.Fatalf("statuses = %+v, want the deployment SLO and the tenant's other one", statuses)
	}
	for i := range 10 {
		eng.ObserveResult(tenantA, "http", "checkout.acme.example", "", true, sloT.Add(-time.Duration(i)*time.Second))
	}
	stricter := authored(t, tenantA, strings.Replace(strings.Replace(checkoutSLO,
		"name: checkout-availability", "name: checkout-latency", 1), "target: 0.99", "target: 0.995", 1))
	eng.SetTenantDefinitions(tenantA, []SLO{stricter})
	if got := eng.Statuses(tenantA)[1]; got.TotalEvents != 10 || got.Objective != 0.995 {
		t.Fatalf("an objective edit dropped the events it still judges: %+v", got)
	}
	moved := authored(t, tenantA, strings.ReplaceAll(strings.Replace(checkoutSLO,
		"name: checkout-availability", "name: checkout-latency", 1), "checkout.acme.example", "pay.acme.example"))
	eng.SetTenantDefinitions(tenantA, []SLO{moved})
	if got := eng.Statuses(tenantA)[1]; got.TotalEvents != 0 {
		t.Fatalf("a selector edit kept another target's events: %+v", got)
	}
	eng.SetTenantDefinitions(tenantA, nil)
	if got := eng.Statuses(tenantA); len(got) != 1 || got[0].Source != "deployment" {
		t.Fatalf("a deleted tenant SLO is still evaluated: %+v", got)
	}
	if _, kept := eng.tenants[tenantA]["checkout-latency"]; kept {
		t.Fatal("a deleted tenant SLO kept its state")
	}
}
