// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package control

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TestTestTargetsAreCheckedBeforeTheyAreSaved is DPR-1099 at the API: a target
// no agent can use is refused with the reason and nothing is stored, while a
// test saved before the check existed can still be paused or renamed by its own
// tenant, and only by it.
func TestTestTargetsAreCheckedBeforeTheyAreSaved(t *testing.T) {
	h, db := setupAPI(t)
	owner, sibling := freshTenant(t, db, "target-a"), freshTenant(t, db, "target-b")
	const pair = "https://10.0.1.5→10.0.3.3"

	rec := apiReq(t, h, http.MethodPost, "/v1/tests", owner, map[string]any{"name": "pair", "type": "http", "target": pair})
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "one host name or IP address") {
		t.Fatalf("create with a pair of hosts = %d %s, want 422 with the reason", rec.Code, rec.Body)
	}

	var saved string
	if err := tenancy.InTenant(tenancy.WithTenant(context.Background(), tenancy.ID(owner)), db.Pool(), func(ctx context.Context, s tenancy.Scope) error {
		if rows, err := (store.Tests{}).List(ctx, s); err != nil || len(rows) != 0 {
			t.Fatalf("the refused test left %d rows (%v)", len(rows), err)
		}
		old, err := store.Tests{}.Create(ctx, s, store.TestInput{Name: "before the check", Type: "http", Target: pair, IntervalSeconds: 60, TimeoutSeconds: 3, Enabled: true})
		if err == nil {
			saved = old.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	edit := func(tenant, target string, enabled bool) int {
		t.Helper()
		return apiReq(t, h, http.MethodPut, "/v1/tests/"+saved, tenant,
			map[string]any{"name": "paused", "type": "http", "target": target, "interval_seconds": 60, "timeout_seconds": 3, "enabled": enabled}).Code
	}
	for _, step := range []struct {
		what, tenant, target string
		want                 int
	}{
		{"the sibling tenant edits it", sibling, pair, http.StatusNotFound},
		{"the owner pauses it as saved", owner, pair, http.StatusOK},
		{"the owner swaps in another bad target", owner, "https://a→b", http.StatusUnprocessableEntity},
		{"the owner corrects it", owner, "https://10.0.3.3", http.StatusOK},
		{"the owner puts the bad target back", owner, pair, http.StatusUnprocessableEntity},
	} {
		if got := edit(step.tenant, step.target, false); got != step.want {
			t.Errorf("%s = %d, want %d", step.what, got, step.want)
		}
	}
}
