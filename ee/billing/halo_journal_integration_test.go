// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

//go:build integration

package billing

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ctlplne/probectl/ee/silo"
	"github.com/ctlplne/probectl/internal/tenancy"
)

func TestHaloJournalKeepsPooledAndSiloedTenantsSeparate(t *testing.T) {
	pool := itPool(t)
	t.Cleanup(pool.Close)
	alpha, beta := uuid.NewString(), uuid.NewString()
	contextID := uuid.NewString()
	devices := []string{uuid.NewString(), uuid.NewString(), uuid.NewString()}
	seedBillableInventory(t, pool, alpha, contextID, devices, 1, 1)
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DELETE FROM tenants WHERE id=ANY($1::uuid[])", []string{alpha, beta}); err != nil {
			t.Error(err)
		}
	})
	seedAutotaskBillingSilo(t, pool, beta, contextID, devices)

	aCtx := tenancy.WithTenant(t.Context(), tenancy.ID(alpha))
	bCtx := tenancy.WithTenant(t.Context(), tenancy.ID(beta))
	journal := haloSyncJournal{pool: pool}
	mapping := HaloSubscriptions{CustomerID: 7, DevicesSubscription: 12, AgentsSubscription: 13}
	aRoute := &HaloBillingWriter{tenant: alpha, subscriptions: mapping}
	bRoute := &HaloBillingWriter{tenant: beta, subscriptions: mapping}
	counts := PSAQuantities{Devices: 1, Agents: 1}
	left, err := journal.reserve(aCtx, aRoute, counts)
	if err != nil {
		t.Fatal(err)
	}
	if repeat, err := journal.reserve(aCtx, aRoute, counts); repeat != nil || !errors.Is(err, errHaloSyncPending) {
		t.Fatal("a second send claim was allowed", err)
	}
	right, err := journal.reserve(bCtx, bRoute, counts)
	if err != nil || right.Tenant == left.Tenant {
		t.Fatal("siloed tenant could not reserve its separate claim", err)
	}
	if _, err := journal.reserve(aCtx, bRoute, counts); !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatal("foreign route acquired a tenant claim", err)
	}
	if closed, err := journal.resolve(bCtx, *left, "confirmed"); closed || !errors.Is(err, tenancy.ErrNoTenant) {
		t.Fatal("sibling tenant closed a foreign attempt", err)
	}
	for _, tc := range []struct {
		ctx    context.Context
		schema string
		seq    int64
		other  string
	}{{aCtx, "public", left.Sequence, beta}, {bCtx, silo.SchemaName(beta), right.Sequence, alpha}} {
		err := tenancy.InTenant(tc.ctx, pool, func(ctx context.Context, scope tenancy.Scope) error {
			var schema string
			var canUpdate bool
			if err := scope.Q.QueryRow(ctx, `SELECT current_schema(), has_table_privilege('psa_halo_sync_pending', 'UPDATE')`).Scan(&schema, &canUpdate); err != nil {
				return err
			}
			if schema != tc.schema || canUpdate {
				t.Errorf("journal schema %q (want %q), app UPDATE = %t", schema, tc.schema, canUpdate)
			}
			own, err := readHaloSync(ctx, scope)
			if err != nil || own == nil || own.Sequence != tc.seq {
				t.Errorf("tenant could not read its own attempt: %v", err)
			}
			var foreign int
			if err := scope.Q.QueryRow(ctx, `SELECT count(*) FROM psa_halo_sync_pending WHERE tenant_id=$1`, tc.other).Scan(&foreign); err != nil {
				return err
			}
			if foreign != 0 {
				t.Error("tenant read a sibling pending row")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if closed, err := journal.resolve(aCtx, *left, "unconfirmed"); !closed || err != nil {
		t.Fatal("original attempt did not close", err)
	}
	newer, err := journal.reserve(aCtx, aRoute, counts)
	if err != nil {
		t.Fatal(err)
	}
	if closed, err := journal.resolve(aCtx, *left, "confirmed"); closed || err != nil {
		t.Fatal("stale result closed a new attempt", err)
	}
	if err := tenancy.InTenant(aCtx, pool, func(ctx context.Context, scope tenancy.Scope) error {
		pending, err := readHaloSync(ctx, scope)
		if err == nil && (pending == nil || pending.Sequence != newer.Sequence) {
			t.Error("newer attempt was lost")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
