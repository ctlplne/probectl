// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// The dark-fleet alert divides two gauges that are sampled as the provider
// role. That role lost its row read on agents (migration 0088), and the gauge
// query still named the table: every sample was refused, the error was
// swallowed and both gauges stayed at zero, so the alert could never fire.
// This samples through the real role against real PostgreSQL.
func TestAgentRegistryGaugesCountTheFleetAsTheProviderRole(t *testing.T) {
	db := setupEnvelopeRewrapDB(t)
	ctx := context.Background()

	stamp := time.Now().UnixNano()
	tn, err := store.NewTenants(db.Pool()).Create(ctx, fmt.Sprintf("fleet-gauge-%d", stamp), "Fleet gauge")
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tn.ID)), db.Pool(), func(ctx context.Context, sc tenancy.Scope) error {
		for name, seen := range map[string]string{"fresh": "now()", "dark": "now() - interval '1 hour'"} {
			if _, err := sc.Q.Exec(ctx,
				`INSERT INTO agents (tenant_id, name, hostname, status, last_seen_at) VALUES ($1, $2, $2, 'online', `+seen+`)`,
				tn.ID, fmt.Sprintf("%s-%d", name, stamp)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("insert agents: %v", err)
	}

	src := &agentRegistryGaugeSource{pool: db.Pool(), cacheFor: agentRegistryGaugeCacheFor}
	expected, fresh := src.sample()
	// Other tests share this database, so the fleet is at least these two.
	if expected < 2 || fresh < 1 {
		t.Fatalf("gauges read expected=%v fresh=%v after one fresh and one dark agent were registered", expected, fresh)
	}
	if fresh >= expected {
		t.Fatalf("the dark agent was counted as fresh: expected=%v fresh=%v", expected, fresh)
	}
}
