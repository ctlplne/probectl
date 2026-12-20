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
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/slo"
	"github.com/ctlplne/probectl/internal/store"
)

const authoredSLODoc = `apiVersion: openslo/v1
kind: SLO
metadata:
  name: checkout-availability
  displayName: Checkout availability
spec:
  service: checkout
  indicator:
    metadata:
      name: checkout-probe-success
    spec:
      ratioMetric:
        good:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              target: checkout.acme.example
              outcome: success
        total:
          metricSource:
            type: probectl
            spec:
              canary_type: http
              target: checkout.acme.example
  timeWindow:
    - duration: 7d
      isRolling: true
  budgetingMethod: Occurrences
  objectives:
    - target: 0.99
`

// TestSLODefinitionsAreAuthoredAuditedAndStayInTheirTenant (FX-48, F42): a
// tenant creates, reads, edits and deletes its own OpenSLO definition; the
// engine evaluates it at once; a stale edit, a deployment name and another
// tenant's label are refused; every write is audited; and another tenant can
// neither see nor change it. A refresher on another replica loads it too.
func TestSLODefinitionsAreAuthoredAuditedAndStayInTheirTenant(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	ctx := context.Background()
	tenantA, tenantB := freshTenant(t, db, "slo-a"), freshTenant(t, db, "slo-b")
	deployment, err := slo.Parse([]byte(strings.Replace(authoredSLODoc, "name: checkout-availability",
		"name: edge-availability\n  labels:\n    tenant: "+tenantA, 1)))
	if err != nil {
		t.Fatal(err)
	}
	// Statuses are evaluated against a fixed synthetic clock (RESIL-002).
	clock := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	engine := slo.NewEngine([]slo.SLO{deployment}).WithClock(clock)
	srv.WithSLO(engine)
	h := srv.Handler()
	userA := createUserWithPerms(t, db, tenantA, "owner@slo-a.test", nil, "metrics.read", "alert.write")
	readerA := createUserWithPerms(t, db, tenantA, "reader@slo-a.test", nil, "metrics.read")
	userB := createUserWithPerms(t, db, tenantB, "owner@slo-b.test", nil, "metrics.read", "alert.write")
	session := func(tenant, user, email string) *http.Cookie {
		sess, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenant, UserID: user, Email: email, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: auth.SessionCookie, Value: sess}
	}
	a, reader, b := session(tenantA, userA, "owner@slo-a.test"), session(tenantA, readerA, "reader@slo-a.test"), session(tenantB, userB, "owner@slo-b.test")
	call := func(c *http.Cookie, method, path string, body any, want int, out any) {
		t.Helper()
		raw := ""
		if body != nil {
			encoded, _ := json.Marshal(body)
			raw = string(encoded)
		}
		rec := sessionReq(t, h, method, path, c, raw)
		for _, next := range rec.Result().Cookies() {
			if next.Name == auth.SessionCookie && next.Value != "" {
				c.Value = next.Value
			}
		}
		if rec.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	const base = "/v1/slos/definitions"
	call(reader, http.MethodPost, base, map[string]string{"document": authoredSLODoc}, http.StatusForbidden, nil)
	call(a, http.MethodPost, base, map[string]string{"document": strings.Replace(authoredSLODoc,
		"name: checkout-availability", "name: edge-availability", 1)}, http.StatusConflict, nil)
	call(a, http.MethodPost, base, map[string]string{"document": strings.Replace(authoredSLODoc,
		"displayName: Checkout availability", "displayName: Checkout availability\n  labels:\n    tenant: "+tenantB, 1)},
		http.StatusUnprocessableEntity, nil)
	var created store.SLODefinition
	call(a, http.MethodPost, base, map[string]string{"document": authoredSLODoc}, http.StatusCreated, &created)
	if created.Name != "checkout-availability" || created.Revision != 1 || !strings.Contains(created.Document, "tenant: "+tenantA) {
		t.Fatalf("created = %+v", created)
	}
	call(a, http.MethodPost, base, map[string]string{"document": authoredSLODoc}, http.StatusConflict, nil)

	var statuses struct {
		Items []slo.Status `json:"items"`
	}
	call(reader, http.MethodGet, "/v1/slos", nil, http.StatusOK, &statuses)
	if len(statuses.Items) != 2 || statuses.Items[0].Name != "checkout-availability" || statuses.Items[0].Source != "tenant" ||
		statuses.Items[1].Source != "deployment" {
		t.Fatalf("tenant A's statuses = %+v", statuses.Items)
	}
	call(b, http.MethodGet, "/v1/slos", nil, http.StatusOK, &statuses)
	if len(statuses.Items) != 0 {
		t.Fatalf("CROSS-TENANT SLO LEAK: tenant B sees %+v", statuses.Items)
	}
	var listB struct {
		Items []store.SLODefinition `json:"items"`
	}
	call(b, http.MethodGet, base, nil, http.StatusOK, &listB)
	call(b, http.MethodGet, base+"/checkout-availability", nil, http.StatusNotFound, nil)
	call(b, http.MethodPut, base+"/checkout-availability", map[string]any{"document": authoredSLODoc, "revision": 1}, http.StatusNotFound, nil)
	call(b, http.MethodDelete, base+"/checkout-availability", nil, http.StatusNotFound, nil)
	if len(listB.Items) != 0 {
		t.Fatalf("CROSS-TENANT SLO LEAK: tenant B lists %+v", listB.Items)
	}

	stricter := strings.Replace(authoredSLODoc, "target: 0.99", "target: 0.995", 1)
	var updated store.SLODefinition
	call(a, http.MethodPut, base+"/checkout-availability", map[string]any{"document": stricter, "revision": 1}, http.StatusOK, &updated)
	if updated.Revision != 2 {
		t.Fatalf("updated = %+v", updated)
	}
	call(a, http.MethodPut, base+"/checkout-availability", map[string]any{"document": stricter, "revision": 1}, http.StatusConflict, nil)
	call(a, http.MethodPut, base+"/checkout-availability", map[string]any{"document": strings.Replace(stricter,
		"name: checkout-availability", "name: renamed", 1), "revision": 2}, http.StatusUnprocessableEntity, nil)
	var got store.SLODefinition
	call(reader, http.MethodGet, base+"/checkout-availability", nil, http.StatusOK, &got)
	if got.Revision != 2 || !strings.Contains(got.Document, "0.995") {
		t.Fatalf("get = %+v", got)
	}

	// A second replica's engine picks the definition up on its refresh.
	other := slo.NewEngine(nil).WithClock(clock)
	if err := NewSLODefinitionRefresher(db.Pool(), other, nil).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if defs := other.SLOsFor(tenantA); len(defs) != 1 || defs[0].Objective != 0.995 || len(other.SLOsFor(tenantB)) != 0 {
		t.Fatalf("the refresher loaded %+v for tenant A", defs)
	}

	call(a, http.MethodDelete, base+"/checkout-availability", nil, http.StatusNoContent, nil)
	call(a, http.MethodGet, base+"/checkout-availability", nil, http.StatusNotFound, nil)
	if defs := engine.SLOsFor(tenantA); len(defs) != 1 || defs[0].Name != "edge-availability" {
		t.Fatalf("a deleted definition is still evaluated: %+v", defs)
	}
	for action, want := range map[string]int{"slo.create": 1, "slo.update": 1, "slo.delete": 1} {
		var n int
		if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND target = 'checkout-availability'`,
			tenantA, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("%s audited %d times, want %d", action, n, want)
		}
	}
}
