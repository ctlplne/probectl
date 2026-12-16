// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration || isolation

package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// An agent's refusal report is stored on its own tenant-scoped row: the other
// tenant never sees it, a newer epoch replaces it, an older epoch cannot roll
// it back, and an empty report clears it.
func TestAgentTestRefusalsStayInTheAgentsTenantAndNeverRollBack(t *testing.T) {
	pool := setup(t.Context(), t)
	t.Cleanup(pool.Close)
	var tenants, agents []string
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, tenants); err != nil {
			t.Error(err)
		}
	})
	for i := range 2 {
		tenant, err := NewTenants(pool).Create(t.Context(), fmt.Sprintf("refusals-%d-%d", i, time.Now().UnixNano()), "Refusals")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tenant.ID)
		agent := uuid.NewString()
		agents = append(agents, agent)
		inTenant(t.Context(), t, pool, tenant.ID, func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (Agents{}).Register(ctx, sc, agent, "edge-"+fmt.Sprint(i), "host", "1.0.0",
				"spiffe://probectl/tenant/"+tenant.ID+"/agent/"+agent, []string{"http"})
			return err
		})
	}
	testID := uuid.NewString()
	set := func(epoch uint64, refusals []TestRefusal) {
		inTenant(t.Context(), t, pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
			return (Agents{}).SetTestRefusals(ctx, sc, agents[0], epoch, refusals)
		})
	}
	read := func(tenant string) []AgentTestRefusal {
		var out []AgentTestRefusal
		inTenant(t.Context(), t, pool, tenant, func(ctx context.Context, sc tenancy.Scope) error {
			var err error
			out, err = (Agents{}).TestRefusals(ctx, sc)
			return err
		})
		return out
	}
	set(4, []TestRefusal{{TestID: testID, Reason: "private_target"}})
	if got := read(tenants[0]); len(got) != 1 || got[0].TestID != testID || got[0].AgentID != agents[0] || got[0].AgentName != "edge-0" {
		t.Fatalf("own tenant must see its agent's refusal: %+v", got)
	}
	if got := read(tenants[1]); len(got) != 0 {
		t.Fatalf("another tenant read a foreign agent's refusals: %+v", got)
	}
	inTenant(t.Context(), t, pool, tenants[1], func(ctx context.Context, sc tenancy.Scope) error {
		// A write naming the other tenant's agent must touch nothing.
		return (Agents{}).SetTestRefusals(ctx, sc, agents[0], 99, nil)
	})
	set(3, nil)
	if got := read(tenants[0]); len(got) != 1 {
		t.Fatalf("an older epoch or a foreign tenant rolled the report back: %+v", got)
	}
	set(5, nil)
	if got := read(tenants[0]); len(got) != 0 {
		t.Fatalf("an empty newer report must clear the refusals: %+v", got)
	}
}
