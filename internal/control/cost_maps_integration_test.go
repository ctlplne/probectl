// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/store"
)

// TestTenantCostMapsPriceOnlyTheirTenantAndAreAudited (FX-48, F41): a tenant
// sets its own zone, owner and budget maps; its flows are priced and
// attributed with them at once, another tenant's identical flow is not, a
// stale edit and a malformed rule are refused, every write is audited, and
// another replica loads the maps on its refresh.
func TestTenantCostMapsPriceOnlyTheirTenantAndAreAudited(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	ctx := context.Background()
	tenantA, tenantB := freshTenant(t, db, "cost-a"), freshTenant(t, db, "cost-b")
	prices, err := cost.LoadPriceTable("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	engine := cost.NewEngine(nil, prices, nil, func() time.Time { return now })
	srv.WithCost(engine)
	h := srv.Handler()
	ownerA := createUserWithPerms(t, db, tenantA, "owner@cost-a.test", nil, "metrics.read", "tenant.write")
	readerA := createUserWithPerms(t, db, tenantA, "reader@cost-a.test", nil, "metrics.read")
	ownerB := createUserWithPerms(t, db, tenantB, "owner@cost-b.test", nil, "metrics.read", "tenant.write")
	session := func(tenant, user, email string) *http.Cookie {
		sess, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenant, UserID: user, Email: email, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: auth.SessionCookie, Value: sess}
	}
	a, reader, b := session(tenantA, ownerA, "owner@cost-a.test"), session(tenantA, readerA, "reader@cost-a.test"), session(tenantB, ownerB, "owner@cost-b.test")
	call := func(c *http.Cookie, method string, body any, want int, out any) {
		t.Helper()
		raw := ""
		if body != nil {
			encoded, _ := json.Marshal(body)
			raw = string(encoded)
		}
		rec := sessionReq(t, h, method, "/v1/cost/maps", c, raw)
		for _, next := range rec.Result().Cookies() {
			if next.Name == auth.SessionCookie && next.Value != "" {
				c.Value = next.Value
			}
		}
		if rec.Code != want {
			t.Fatalf("%s /v1/cost/maps = %d, want %d: %s", method, rec.Code, want, rec.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	maps := store.TenantCostMaps{
		Zones:    "10.1.0.0/16=use1-az1/us-east-1,10.2.0.0/16=use1-az2/us-east-1",
		Services: "10.1.0.0/16=checkout:payments",
		Budgets:  "team:payments=500",
	}
	call(reader, http.MethodPut, maps, http.StatusForbidden, nil)
	call(a, http.MethodPut, store.TenantCostMaps{Zones: "not-a-cidr=z"}, http.StatusUnprocessableEntity, nil)
	var saved store.TenantCostMaps
	call(a, http.MethodPut, maps, http.StatusOK, &saved)
	if saved.Revision != 1 || saved.Zones != maps.Zones || saved.UpdatedAt == nil {
		t.Fatalf("saved = %+v", saved)
	}
	call(a, http.MethodPut, maps, http.StatusConflict, nil) // revision 0 again: stale

	flow := cost.FlowSample{Src: "10.1.0.5", Dst: "10.2.0.9", Bytes: 1 << 30, At: now}
	engine.Observe(tenantA, flow)
	engine.Observe(tenantB, flow)
	if sa, sb := engine.Summary(tenantA), engine.Summary(tenantB); !sa.ZonesMapped || sa.TotalUSD <= 0 || sb.ZonesMapped || sb.TotalUSD != 0 {
		t.Fatalf("tenant A's maps must price only its own flow: A %+v, B %+v", sa, sb)
	}
	var readB store.TenantCostMaps
	call(b, http.MethodGet, nil, http.StatusOK, &readB)
	if readB.Revision != 0 || readB.Zones != "" {
		t.Fatalf("CROSS-TENANT COST MAPS LEAK: tenant B reads %+v", readB)
	}
	var readA store.TenantCostMaps
	call(reader, http.MethodGet, nil, http.StatusOK, &readA)
	if readA.Revision != 1 || readA.Budgets != maps.Budgets {
		t.Fatalf("tenant A reads %+v", readA)
	}

	// Another replica's engine loads the maps on its refresh.
	other := cost.NewEngine(nil, prices, nil, func() time.Time { return now })
	if err := NewCostMapsRefresher(db.Pool(), other, nil).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	other.Observe(tenantA, flow)
	if !other.Summary(tenantA).ZonesMapped {
		t.Fatal("the refresher did not load tenant A's maps")
	}

	saved.Zones, saved.Services, saved.Budgets = "", "", ""
	call(a, http.MethodPut, saved, http.StatusOK, &saved)
	if engine.Summary(tenantA).ZonesMapped || saved.Revision != 2 {
		t.Fatalf("emptied maps kept pricing tenant A: %+v", saved)
	}
	var n int
	if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'cost.maps_update'`, tenantA).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("cost.maps_update audited %d times, want 2", n)
	}
}
