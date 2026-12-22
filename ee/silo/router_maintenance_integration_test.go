// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package silo

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// The audit clean-up works under a role that cannot read the tenant registry. On an
// idle control plane it is the first to need a fresh route, so the router must look
// one up under its own role; otherwise a siloed tenant's records are never pruned.
func TestAuditCleanupFindsASiloedTenantsRouteOnAnIdleControlPlane(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	tenant := mkTenant(t, pool, fmt.Sprintf("idle-route-%d", time.Now().UTC().UnixNano()), "siloed", "")
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM public.tenants WHERE id = $1::uuid`, tenant)
	})
	target, err := NewRouter(pool, nil, time.Second).TargetsFor(tenancy.WithAuditMaintenance(t.Context()), tenant)
	if err != nil || target.PGSchema == "" {
		t.Fatalf("route = %+v (%v), want the tenant's own schema", target, err)
	}
}
