// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package store

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// Two tenants whose laptops share a host name each learn only their own, even
// when one asks for the other's by ID.
func TestAgentNamesStayInTheirTenant(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	type lane struct{ tenant, named, unnamed string }
	lanes := [2]lane{}
	for i := range lanes {
		tenant, err := NewTenants(pool).Create(ctx, fmt.Sprintf("names-%d-%d", i, time.Now().UnixNano()), "names")
		if err != nil {
			t.Fatal(err)
		}
		lanes[i] = lane{tenant.ID, uuid.NewString(), uuid.NewString()}
		inTenant(ctx, t, pool, tenant.ID, func(ctx context.Context, sc tenancy.Scope) error {
			if _, err := (Agents{}).Register(ctx, sc, lanes[i].named, fmt.Sprintf("Ada's laptop %d", i), "laptop", "1", "", nil); err != nil {
				return err
			}
			_, err := (Agents{}).Register(ctx, sc, lanes[i].unnamed, "", "laptop-2", "1", "", nil)
			return err
		})
	}
	ask := []string{lanes[0].named, lanes[0].unnamed, lanes[1].named, lanes[1].unnamed, uuid.NewString(), "not an id"}
	for i, own := range lanes {
		inTenant(ctx, t, pool, own.tenant, func(ctx context.Context, sc tenancy.Scope) error {
			got, err := (Agents{}).Names(ctx, sc, ask)
			if want := map[string]string{own.named: fmt.Sprintf("Ada's laptop %d", i), own.unnamed: "laptop-2"}; err == nil && !maps.Equal(got, want) {
				t.Errorf("tenant %d reads the names %v, want %v", i, got, want)
			}
			if err != nil {
				return err
			}
			agents, err := (Agents{}).ListByID(ctx, sc, ask)
			if len(agents) != 2 {
				t.Errorf("tenant %d lists %d agents by ID, want its own two", i, len(agents))
			}
			for _, agent := range agents {
				if agent.TenantID != own.tenant || (agent.ID != own.named && agent.ID != own.unnamed) {
					t.Errorf("tenant %d was given agent %s of tenant %s", i, agent.ID, agent.TenantID)
				}
			}
			return err
		})
	}
}
