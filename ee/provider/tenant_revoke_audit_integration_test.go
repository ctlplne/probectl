// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package provider

import (
	"context"
	"testing"
	"time"
)

func TestPGTenantRevokeLeavesDurableBoundedAuditWork(t *testing.T) {
	store, _, op, tenant, now := breakGlassRacePair(t)
	ctx := context.Background()
	grant := newPendingGrant(t, store, op, tenant, now)
	if _, err := store.ConsentGrant(ctx, grant.ID, "admin@example.test", now); err != nil {
		t.Fatal(err)
	}
	revoked, err := store.RevokeGrantForTenant(ctx, grant.ID, "admin@example.test", now.Add(time.Second))
	if err != nil || revoked.RevokedAt == nil || !revoked.tenantRevokeAuditPending || revoked.Usable(now.Add(2*time.Second)) {
		t.Fatalf("revoke did not deny access and persist audit work: %+v err=%v", revoked, err)
	}
	pending, err := store.ListPendingTenantRevokeAudits(ctx, 1)
	if err != nil || len(pending) != 1 || pending[0].ID != grant.ID || pending[0].TenantID != tenant.ID {
		t.Fatalf("bounded pending read = %+v, %v", pending, err)
	}
	if err := store.MarkTenantRevokeAuditAttempted(ctx, grant.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkTenantRevokeAuditDelivered(ctx, grant.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkTenantRevokeAuditDelivered(ctx, grant.ID); err != nil {
		t.Fatalf("delivery status retry was not idempotent: %v", err)
	}
	pending, err = store.ListPendingTenantRevokeAudits(ctx, 1)
	if err != nil || len(pending) != 0 {
		t.Fatalf("delivered grant remained pending: %+v err=%v", pending, err)
	}
}
