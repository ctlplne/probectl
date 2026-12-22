//go:build integration

// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package control

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/auth"
	"github.com/ctlplne/probectl/internal/config"
	"github.com/ctlplne/probectl/internal/govern"
	"github.com/ctlplne/probectl/internal/store/pathstore"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// DPR-1100: MCP is a free feature, but in the free edition nothing could give
// the consent it needs. With no license, a tenant admin now turns it on; the
// next MCP call works; a second tenant stays refused; and turning it off stops
// the next call. Every change is on the tenant's own audit chain with the
// answer it replaced, and no other governance setting moves.
func TestAIConsentOpensMCPForOneTenantInTheFreeEdition(t *testing.T) {
	apiServer, db := setupAPIServerWithLatest(t, nil)
	h := apiServer.Handler()
	log := quietLog()
	cfg := &config.Config{AIMaxEvidence: 50}
	mcp := NewMCPServer(cfg, log, db.Pool(), pathstore.NewMemory(), 120, NewAIEgressGate(cfg, log, db.Pool()), nil, nil)

	tenantA, tenantB := freshTenant(t, db, "ai-consent-a"), freshTenant(t, db, "ai-consent-b")
	call := 0
	listTests := func(tenant string) (bool, string) {
		t.Helper()
		call++
		res := mcpToolResult(t, mcp, &auth.Principal{TenantID: tenant, Permissions: map[string]bool{"test.read": true}}, call, "list_tests", nil)
		text := ""
		if content, _ := res["content"].([]any); len(content) > 0 {
			text, _ = content[0].(map[string]any)["text"].(string)
		}
		return res["isError"] != true, text
	}
	consent := func(tenant string) bool {
		t.Helper()
		rec := apiReq(t, h, http.MethodGet, "/v1/ai/consent", tenant, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("read consent = %d %s", rec.Code, rec.Body)
		}
		var out aiConsentView
		mustJSON(t, rec, &out)
		return out.AIRemoteEgress
	}
	set := func(tenant string, allowed bool) {
		t.Helper()
		if rec := apiReq(t, h, http.MethodPut, "/v1/ai/consent", tenant, map[string]any{"ai_remote_egress": allowed}); rec.Code != http.StatusOK {
			t.Fatalf("set consent %v = %d %s", allowed, rec.Code, rec.Body)
		}
	}

	// The tenant already has a policy of its own, which the switch must not touch.
	seeded := govern.Policy{RedactFrom: govern.ClassConfidential, RedactExport: true}
	policies := govern.NewPolicyStore(db.Pool())
	if err := policies.ChangeTenantPolicy(t.Context(), tenantA, "seed", func(govern.Policy) (govern.Policy, error) { return seeded, nil },
		func(context.Context, tenancy.Scope, govern.PolicyChange) error { return nil }); err != nil {
		t.Fatal(err)
	}

	if consent(tenantA) || consent(tenantB) {
		t.Fatal("consent was on before anybody allowed it")
	}
	ok, refusal := listTests(tenantA)
	if ok || !strings.Contains(refusal, "Admin, Data & retention") {
		t.Fatalf("refused call = %v %q, want it to say where an admin allows it", ok, refusal)
	}

	set(tenantA, true)
	if ok, text := listTests(tenantA); !ok {
		t.Fatalf("MCP after tenant A allowed it: %q", text)
	}
	if ok, _ := listTests(tenantB); ok || consent(tenantB) {
		t.Fatal("tenant A's answer opened tenant B")
	}
	pol, _, err := policies.TenantPolicy(t.Context(), tenantA)
	if err != nil || pol.RedactFrom != seeded.RedactFrom || !pol.RedactExport || !pol.AIRemoteEgress {
		t.Fatalf("the rest of tenant A's policy moved: %+v, %v", pol, err)
	}

	set(tenantA, false)
	if ok, _ := listTests(tenantA); ok {
		t.Fatal("MCP still answered after tenant A stopped it")
	}

	changes := map[string]int{}
	for _, ev := range listAudit(t, h, tenantA) {
		if ev.Action == aiConsentAuditAction {
			changes[fmt.Sprintf("%v to %v", ev.Data["prior_ai_remote_egress"], ev.Data["ai_remote_egress"])]++
		}
	}
	if len(changes) != 2 || changes["false to true"] != 1 || changes["true to false"] != 1 {
		t.Fatalf("tenant A's audit chain records %v, want one change on and one off", changes)
	}
	if ok, detail := verifyAudit(t, h, tenantA); !ok {
		t.Fatalf("tenant A's audit chain does not verify: %s", detail)
	}
	for _, ev := range listAudit(t, h, tenantB) {
		if ev.Action == aiConsentAuditAction {
			t.Fatal("tenant B's audit chain holds tenant A's change")
		}
	}
}
