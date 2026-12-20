// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package cost

import (
	"testing"
	"time"
)

// FX-48 (F41): a tenant's own maps price and attribute only its own flows,
// raise its own budget alerts, and an empty set returns it to the
// deployment's maps.
func TestTenantMapsPriceAndAttributeOnlyTheirTenant(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	prices, err := LoadPriceTable("")
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(nil, prices, nil, func() time.Time { return now })
	rules, err := ParseTenantMaps(TenantMaps{
		Zones:    "10.1.0.0/16=use1-az1/us-east-1,10.2.0.0/16=use1-az2/us-east-1",
		Services: "10.1.0.0/16=checkout:payments",
		Budgets:  "team:payments=0.000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.SetTenantRules("tenant-a", rules)
	flow := FlowSample{Src: "10.1.0.5", Dst: "10.2.0.9", Bytes: 1 << 30, At: now}
	signals := eng.Observe("tenant-a", flow)
	other := eng.Observe("tenant-b", flow)
	a, b := eng.Summary("tenant-a"), eng.Summary("tenant-b")
	if !a.ZonesMapped || a.TotalUSD <= 0 || len(signals) != 1 || signals[0].TenantID != "tenant-a" {
		t.Fatalf("tenant A's own maps did not price its flow or alert its budget: %+v %+v", a, signals)
	}
	if b.ZonesMapped || b.TotalUSD != 0 || len(other) != 0 {
		t.Fatalf("tenant A's maps priced tenant B's flow: %+v %+v", b, other)
	}
	eng.SetTenantRules("tenant-a", TenantRules{})
	if eng.Summary("tenant-a").ZonesMapped {
		t.Fatal("an empty set kept tenant A's maps")
	}
	for _, bad := range []TenantMaps{{Zones: "not-a-cidr=z"}, {Services: "not-a-cidr=checkout:payments"}, {Budgets: "team:x=-1"}} {
		if _, err := ParseTenantMaps(bad); err == nil {
			t.Fatalf("%+v was accepted", bad)
		}
	}
}
