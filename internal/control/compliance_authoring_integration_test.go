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
	"github.com/ctlplne/probectl/internal/compliance"
	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/store/flowstore"
)

// TestSegmentationPoliciesAreDeclaredAuditedAndStayInTheirTenant: in the
// multi-tenant profile, which has no policy directory, a tenant declares, reads,
// edits and deletes its own policy; its past and live traffic is judged at once; a
// stale edit, a deployment's name and a malformed policy are refused; every write
// is audited with what it forbade; and another tenant with the same addresses can
// neither see the policy, change it nor be judged by it.
func TestSegmentationPoliciesAreDeclaredAuditedAndStayInTheirTenant(t *testing.T) {
	srv, db := setupSessionAPI(t, auth.Identity{})
	ctx := context.Background()
	tenantA, tenantB := freshTenant(t, db, "seg-a"), freshTenant(t, db, "seg-b")
	reserved, err := compliance.ValidateAuthored(compliance.Policy{Name: "reserved",
		Zones: []compliance.Zone{{Name: "a", CIDRs: []string{"10.1.0.0/16"}}, {Name: "b", CIDRs: []string{"10.2.0.0/16"}}},
		Rules: []compliance.Rule{{ID: "apart", From: "a", To: "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := compliance.NewTenantEngine(map[string][]compliance.Policy{tenantA: {reserved}})
	if err != nil {
		t.Fatal(err)
	}
	flows := flowstore.NewMemory()
	hourAgo := time.Now().UTC().Add(-time.Hour)
	if err := flows.Insert(ctx, []flowstore.Row{
		complianceRestoreFlow(tenantA, "10.20.1.5", "10.10.2.9", 443, hourAgo),
		complianceRestoreFlow(tenantB, "10.20.1.5", "10.10.2.9", 443, hourAgo),
	}); err != nil {
		t.Fatal(err)
	}
	srv.WithCompliance(engine).WithFlowStore(flows)
	if !srv.EnableComplianceRestore() {
		t.Fatal("stored flows cannot be read back")
	}
	refresher := NewComplianceRefresher(db.Pool(), engine, srv.RestoreCompliance, nil)
	h := srv.Handler()
	ownerA := createUserWithPerms(t, db, tenantA, "owner@seg-a.test", nil, "threat.read", "alert.write")
	readerA := createUserWithPerms(t, db, tenantA, "reader@seg-a.test", nil, "threat.read")
	ownerB := createUserWithPerms(t, db, tenantB, "owner@seg-b.test", nil, "threat.read", "alert.write")
	session := func(tenant, user, email string) *http.Cookie {
		sess, err := srv.sessions.Issue(ctx, auth.Session{TenantID: tenant, UserID: user, Email: email, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: auth.SessionCookie, Value: sess}
	}
	a, reader, b := session(tenantA, ownerA, "owner@seg-a.test"), session(tenantA, readerA, "reader@seg-a.test"), session(tenantB, ownerB, "owner@seg-b.test")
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
	const base = "/v1/compliance/policies"
	policy := func(name string, ports ...int) map[string]any {
		return map[string]any{"name": name,
			"zones": []map[string]any{{"name": "office", "cidrs": []string{"10.20.0.0/16"}}, {"name": "vault", "cidrs": []string{"10.10.0.0/16"}}},
			"rules": []map[string]any{{"id": "office-to-vault", "description": "Office machines stay out of the vault", "from": "office", "to": "vault",
				"ports": ports, "frameworks": map[string]string{"pci-dss": "Req 1.3"}}}}
	}
	call(reader, http.MethodPost, base, map[string]any{"policy": policy("vault", 443)}, http.StatusForbidden, nil)
	call(a, http.MethodPost, base, map[string]any{"policy": policy("reserved", 443)}, http.StatusConflict, nil)
	call(a, http.MethodPost, base, map[string]any{"policy": policy("Not A Name", 443)}, http.StatusUnprocessableEntity, nil)
	call(a, http.MethodPost, base, map[string]any{"policy": policy("vault", 443), "tenant": tenantB}, http.StatusBadRequest, nil)
	var created store.SegmentationPolicy
	call(a, http.MethodPost, base, map[string]any{"policy": policy("vault", 443)}, http.StatusCreated, &created)
	if created.Revision != 1 || created.Policy.Name != "vault" || len(created.Policy.Rules) != 1 || created.Policy.Rules[0].Ports[0] != 443 {
		t.Fatalf("created = %+v", created)
	}
	call(a, http.MethodPost, base, map[string]any{"policy": policy("vault", 443)}, http.StatusConflict, nil)

	verdict := func(c *http.Cookie) (compliance.Verdict, uint64) {
		t.Helper()
		var status struct {
			Items []compliance.RuleResult `json:"items"`
		}
		call(c, http.MethodGet, "/v1/compliance", nil, http.StatusOK, &status)
		for _, item := range status.Items {
			if item.Policy == "vault" {
				return item.Verdict, item.Violations
			}
		}
		return "", 0
	}
	// The hour-old flow comes back from the store on the next refresh.
	if err := refresher.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if got, n := verdict(reader); got == compliance.VerdictViolation && n == 1 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the stored violation was not found: %s %d", got, n)
		}
	}
	live := compliance.FlowObs{Src: "10.20.1.5", Dst: "10.10.2.9", DstPort: 443, Source: "flow", At: time.Now().UTC().Add(time.Second)}
	if signals := engine.Observe(tenantA, live); len(signals) != 1 || signals[0].TenantID != tenantA {
		t.Fatalf("a live violation raised %+v", signals)
	}
	if signals := engine.Observe(tenantB, live); len(signals) != 0 {
		t.Fatalf("CROSS-TENANT VERDICT: tenant B was judged by tenant A's policy: %+v", signals)
	}
	if got, _ := verdict(b); got != "" {
		t.Fatalf("CROSS-TENANT LEAK: tenant B sees tenant A's verdict %q", got)
	}
	var listB struct {
		Items []store.SegmentationPolicy `json:"items"`
	}
	call(b, http.MethodGet, base, nil, http.StatusOK, &listB)
	if len(listB.Items) != 0 {
		t.Fatalf("CROSS-TENANT LEAK: tenant B lists %+v", listB.Items)
	}
	call(b, http.MethodGet, base+"/vault", nil, http.StatusNotFound, nil)
	call(b, http.MethodPut, base+"/vault", map[string]any{"policy": policy("vault", 22), "revision": 1}, http.StatusNotFound, nil)
	call(b, http.MethodDelete, base+"/vault", nil, http.StatusNotFound, nil)

	var updated store.SegmentationPolicy
	call(a, http.MethodPut, base+"/vault", map[string]any{"policy": policy("vault", 22), "revision": 1}, http.StatusOK, &updated)
	call(a, http.MethodPut, base+"/vault", map[string]any{"policy": policy("vault", 80), "revision": 1}, http.StatusConflict, nil)
	call(a, http.MethodPut, base+"/vault", map[string]any{"policy": policy("renamed", 22), "revision": 2}, http.StatusUnprocessableEntity, nil)
	call(a, http.MethodPut, base+"/vault", map[string]any{"policy": policy("vault", 22)}, http.StatusUnprocessableEntity, nil)
	var got store.SegmentationPolicy
	call(reader, http.MethodGet, base+"/vault", nil, http.StatusOK, &got)
	if updated.Revision != 2 || got.Revision != 2 || got.Policy.Rules[0].Ports[0] != 22 {
		t.Fatalf("updated = %+v, read = %+v", updated, got)
	}
	if v, n := verdict(reader); v == compliance.VerdictViolation || n != 0 {
		t.Fatalf("the verdict still counts what the old rule forbade: %s %d", v, n)
	}

	// Another replica picks the policy up on its refresh.
	other, err := compliance.NewTenantEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewComplianceRefresher(db.Pool(), other, nil, nil).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if names := other.PoliciesFor(tenantA); len(names) != 1 || names[0] != "vault" || len(other.PoliciesFor(tenantB)) != 0 {
		t.Fatalf("the other replica holds %v for tenant A and %v for tenant B", names, other.PoliciesFor(tenantB))
	}

	call(a, http.MethodDelete, base+"/vault", nil, http.StatusNoContent, nil)
	call(a, http.MethodGet, base+"/vault", nil, http.StatusNotFound, nil)
	if v, _ := verdict(reader); v != "" {
		t.Fatalf("a deleted policy still gives the verdict %q", v)
	}
	for action, want := range map[string]int{"segmentation.create": 1, "segmentation.update": 1, "segmentation.delete": 1} {
		var n int
		if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND target = 'vault'`,
			tenantA, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("%s audited %d times, want %d", action, n, want)
		}
	}
}
