// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ctlplne/probectl/internal/license"
)

type transientTenantAudit struct {
	memTenantAudit
	fail bool
}

type transientDeliveryMarkerStore struct {
	Store
	fail bool
}

func (s *transientDeliveryMarkerStore) MarkTenantRevokeAuditDelivered(ctx context.Context, id string) error {
	if s.fail {
		s.fail = false
		return errors.New("provider delivery marker temporarily unavailable")
	}
	return s.Store.MarkTenantRevokeAuditDelivered(ctx, id)
}

func (a *transientTenantAudit) AppendTenantAudit(ctx context.Context, tenantID, actor, action, target string, data map[string]any) error {
	if a.fail {
		a.fail = false
		return errors.New("tenant audit temporarily unavailable")
	}
	return a.memTenantAudit.AppendTenantAudit(ctx, tenantID, actor, action, target, data)
}

func TestTenantRevokeAuditFailureCanBeReconciledWithoutRestoringAccess(t *testing.T) {
	f := newFixture(t, licenseManager(t, license.TierMSP, 0, 90*24*time.Hour))
	audit := &transientTenantAudit{fail: true}
	f.svc.WithTenantAudit(audit)
	now := time.Now().UTC()
	grant, err := f.store.CreateGrant(t.Context(), Grant{
		TenantID: "tnA", OperatorID: "op1", OperatorEmail: "op@example.test",
		Reason: "incident", Scope: "read", GrantedBy: "op@example.test",
		GrantedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ConsentGrant(t.Context(), grant.ID, "admin@example.test", now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.TenantRevoke(t.Context(), "tnA", grant.ID, "admin@example.test"); err == nil {
		t.Fatal("tenant audit failure was reported as a successful revoke")
	}
	got, err := f.store.GetGrant(t.Context(), grant.ID)
	if err != nil || got.RevokedAt == nil || got.Usable(now.Add(time.Second)) {
		t.Fatalf("tenant audit failure restored operator access: grant=%+v err=%v", got, err)
	}
	if n := f.audit.count("provider.breakglass_revoke"); n != 1 {
		t.Fatalf("first revoke has %d provider audit events, want 1", n)
	}
	if n := audit.count("tnA", "breakglass.revoke"); n != 0 {
		t.Fatalf("failed tenant append created %d events, want 0", n)
	}
	if pending, err := f.store.ListPendingTenantRevokeAudits(t.Context(), 10); err != nil || len(pending) != 1 || pending[0].ID != grant.ID {
		t.Fatalf("failed append was not durably pending: grants=%+v err=%v", pending, err)
	}
	if _, err := f.svc.TenantRevoke(t.Context(), "tnA", grant.ID, "admin@example.test"); err != nil {
		t.Fatalf("retry could not reconcile the missing tenant audit receipt: %v", err)
	}
	if n := f.audit.count("provider.breakglass_revoke"); n != 1 {
		t.Fatalf("retry duplicated provider revoke event: %d", n)
	}
	if n := audit.count("tnA", "breakglass.revoke"); n != 1 {
		t.Fatalf("retry left %d tenant audit events, want 1", n)
	}
	if pending, err := f.store.ListPendingTenantRevokeAudits(t.Context(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("successful retry left a pending grant: %+v err=%v", pending, err)
	}
	if _, err := f.svc.TenantRevoke(t.Context(), "tnA", grant.ID, "other-admin@example.test"); err != nil {
		t.Fatalf("completed tenant revoke was not idempotent: %v", err)
	}
	if n := audit.count("tnA", "breakglass.revoke"); n != 1 {
		t.Fatalf("idempotent retry duplicated tenant receipt: %d", n)
	}

	second, err := f.store.CreateGrant(t.Context(), Grant{
		TenantID: "tnA", OperatorID: "op2", OperatorEmail: "op2@example.test",
		Reason: "second incident", Scope: "read", GrantedBy: "op@example.test",
		GrantedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ConsentGrant(t.Context(), second.ID, "admin@example.test", now); err != nil {
		t.Fatal(err)
	}
	audit.fail = true
	if _, err := f.svc.TenantRevoke(t.Context(), "tnA", second.ID, "admin@example.test"); err == nil {
		t.Fatal("second transient tenant audit failure was reported as success")
	}
	if n, err := f.svc.ReconcilePendingTenantRevokes(t.Context(), 10); err != nil || n != 1 {
		t.Fatalf("background reconciliation = (%d, %v), want one receipt", n, err)
	}
	if n, err := f.svc.ReconcilePendingTenantRevokes(t.Context(), 10); err != nil || n != 0 {
		t.Fatalf("repeated background reconciliation = (%d, %v), want no pending work", n, err)
	}
	if n := f.audit.count("provider.breakglass_revoke"); n != 2 {
		t.Fatalf("background recovery duplicated provider event: %d", n)
	}
	if n := audit.count("tnA", "breakglass.revoke"); n != 2 {
		t.Fatalf("background recovery left %d tenant receipts, want 2", n)
	}
}

func TestTenantRevokeDeliveryMarkerFailureDoesNotDuplicateTenantReceipt(t *testing.T) {
	f := newFixture(t, licenseManager(t, license.TierMSP, 0, 90*24*time.Hour))
	store := &transientDeliveryMarkerStore{Store: f.store, fail: true}
	f.svc.store = store
	audit := &memTenantAudit{}
	f.svc.WithTenantAudit(audit)
	now := time.Now().UTC()
	grant, err := f.store.CreateGrant(t.Context(), Grant{
		TenantID: "tnA", OperatorID: "op1", OperatorEmail: "op@example.test",
		Reason: "incident", Scope: "read", GrantedBy: "op@example.test",
		GrantedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ConsentGrant(t.Context(), grant.ID, "admin@example.test", now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.TenantRevoke(t.Context(), "tnA", grant.ID, "admin@example.test"); err == nil {
		t.Fatal("failed delivery marker was reported as a complete revoke")
	}
	if n := audit.count("tnA", "breakglass.revoke"); n != 1 {
		t.Fatalf("tenant receipt count after marker failure = %d, want 1", n)
	}
	if pending, err := f.store.ListPendingTenantRevokeAudits(t.Context(), 10); err != nil || len(pending) != 1 {
		t.Fatalf("failed marker did not retain retry work: %+v err=%v", pending, err)
	}
	if n, err := f.svc.ReconcilePendingTenantRevokes(t.Context(), 10); err != nil || n != 1 {
		t.Fatalf("reconcile completed receipt = (%d, %v), want one", n, err)
	}
	if n := audit.count("tnA", "breakglass.revoke"); n != 1 {
		t.Fatalf("retry duplicated tenant receipt: %d", n)
	}
	if n := f.audit.count("provider.breakglass_revoke"); n != 1 {
		t.Fatalf("retry duplicated provider receipt: %d", n)
	}
}
