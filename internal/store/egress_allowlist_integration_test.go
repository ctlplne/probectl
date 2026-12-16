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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// A tenant's approved internal destinations are its own: another tenant can
// neither read, remove nor be covered by them, a malformed or forbidden entry
// is refused, and an entry is stored once in its canonical form.
func TestEgressAllowlistStaysInItsTenant(t *testing.T) {
	pool := setup(t.Context(), t)
	t.Cleanup(pool.Close)
	var tenants []string
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=ANY($1::uuid[])`, tenants); err != nil {
			t.Error(err)
		}
	})
	for i := range 2 {
		tenant, err := NewTenants(pool).Create(t.Context(), fmt.Sprintf("egress-%d-%d", i, time.Now().UnixNano()), "Egress")
		if err != nil {
			t.Fatal(err)
		}
		tenants = append(tenants, tenant.ID)
	}
	var added *EgressAllowEntry
	inTenant(t.Context(), t, pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		var err error
		added, err = (EgressAllowlist{}).Add(ctx, sc, " Hooks.Corp.Example ", "on-call bridge", "admin@a")
		return err
	})
	if added.Entry != "hooks.corp.example" || added.TenantID != tenants[0] {
		t.Fatalf("stored entry = %+v, want the canonical hostname in its own tenant", added)
	}
	for _, bad := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.0/8", "*.corp.example"} {
		err := inTenantErr(t.Context(), pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
			_, err := (EgressAllowlist{}).Add(ctx, sc, bad, "", "admin@a")
			return err
		})
		if !isKind(err, apierror.KindValidation) {
			t.Errorf("Add(%q) = %v, want a validation refusal", bad, err)
		}
	}
	err := inTenantErr(t.Context(), pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		_, err := (EgressAllowlist{}).Add(ctx, sc, "hooks.corp.example", "", "admin@a")
		return err
	})
	if !isKind(err, apierror.KindConflict) {
		t.Errorf("a duplicate entry = %v, want a conflict", err)
	}
	inTenant(t.Context(), t, pool, tenants[1], func(ctx context.Context, sc tenancy.Scope) error {
		list, err := (EgressAllowlist{}).List(ctx, sc)
		if err != nil || len(list) != 0 {
			t.Errorf("another tenant read %+v (%v), want nothing", list, err)
		}
		ds, err := (EgressAllowlist{}).Destinations(ctx, sc)
		if err != nil || ds.Covers("hooks.corp.example") {
			t.Errorf("another tenant is covered by a foreign approval: %v %v", ds, err)
		}
		if _, err := (EgressAllowlist{}).Remove(ctx, sc, added.ID); !isKind(err, apierror.KindNotFound) {
			t.Errorf("another tenant removed a foreign entry: %v", err)
		}
		return nil
	})
	inTenant(t.Context(), t, pool, tenants[0], func(ctx context.Context, sc tenancy.Scope) error {
		ds, err := (EgressAllowlist{}).Destinations(ctx, sc)
		if err != nil || !ds.Covers("hooks.corp.example") {
			t.Errorf("own tenant is not covered by its approval: %v %v", ds, err)
		}
		entry, err := (EgressAllowlist{}).Remove(ctx, sc, added.ID)
		if err != nil || entry != "hooks.corp.example" {
			t.Errorf("Remove = %q, %v", entry, err)
		}
		return nil
	})
}

func isKind(err error, kind apierror.Kind) bool {
	e, ok := apierror.As(err)
	return ok && e.Kind == kind
}

func inTenantErr(ctx context.Context, pool *pgxpool.Pool, id string, fn func(context.Context, tenancy.Scope) error) error {
	return tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(id)), pool, fn)
}
