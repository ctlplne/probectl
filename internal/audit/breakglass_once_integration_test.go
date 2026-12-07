// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

//go:build integration

package audit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/store"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestBreakGlassTenantRevokeReceiptIsIdempotentAndTenantScoped(t *testing.T) {
	ctx := context.Background()
	pool := setup(ctx, t)
	defer pool.Close()
	suffix := fmt.Sprint(time.Now().UnixNano())
	tenants := store.NewTenants(pool)
	a, err := tenants.Create(ctx, "bg-audit-a-"+suffix, "Break-glass audit A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := tenants.Create(ctx, "bg-audit-b-"+suffix, "Break-glass audit B")
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{"operator": "op@example.test", "operator_id": "op1", "reason": "incident"}
	for _, tenantID := range []string{a.ID, b.ID} {
		if err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), pool,
			func(ctx context.Context, sc tenancy.Scope) error {
				for i := 0; i < 2; i++ {
					if err := TenantAppendBreakGlassRevokeOnce(ctx, sc, "admin@example.test", "grant-1", data); err != nil {
						return err
					}
				}
				var n int
				if err := sc.Q.QueryRow(ctx,
					`SELECT count(*) FROM audit_events WHERE tenant_id=$1::uuid AND action='breakglass.revoke' AND target='grant-1'`, tenantID).Scan(&n); err != nil {
					return err
				}
				if n != 1 {
					t.Errorf("tenant %s has %d receipts, want one", tenantID, n)
				}
				if err := TenantAppendBreakGlassRevokeOnce(ctx, sc, "other-admin@example.test", "grant-1", data); err == nil {
					t.Error("conflicting actor reused the tenant receipt")
				}
				return nil
			}); err != nil {
			t.Fatal(err)
		}
	}
}
