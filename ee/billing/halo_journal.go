// SPDX-License-Identifier: LicenseRef-Probectl-Commercial
//
// Licensed under the probectl Commercial Source License; see ee/LICENSE.
// Production use requires a valid commercial agreement; resale additionally
// requires an MSP entitlement and reseller agreement.

package billing

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/audit"
	"github.com/ctlplne/probectl/internal/tenancy"
)

type pendingHaloSync struct {
	Tenant        tenancy.ID
	Sequence      int64
	Counts        PSAQuantities
	Subscriptions HaloSubscriptions
}

type haloSyncJournal struct{ pool *pgxpool.Pool }

var errHaloSyncPending = errors.New("billing: a Halo quantity sync is already pending")

// reserve commits the audit intent and the recoverable claim atomically.
// A second worker cannot get a fresh send claim for this tenant until the
// original result commits or recovery observes the vendor's absolute counts.
func (j haloSyncJournal) reserve(ctx context.Context, route *HaloBillingWriter, counts PSAQuantities) (*pendingHaloSync, error) {
	bound, ok := tenancy.FromContext(ctx)
	if !ok || bound.String() != route.tenant {
		return nil, tenancy.ErrNoTenant
	}
	var claim *pendingHaloSync
	err := tenancy.InTenant(ctx, j.pool, func(ctx context.Context, scope tenancy.Scope) error {
		if err := lockPSAJournal(ctx, scope); err != nil {
			return err
		}
		mapping := route.subscriptions
		event, err := audit.TenantAppend(ctx, scope, "system:psa-billing", "billing.psa.sync.requested", "halopsa", map[string]any{
			"devices": counts.Devices, "agents": counts.Agents, "customer_id": mapping.CustomerID,
			"devices_subscription_id": mapping.DevicesSubscription, "agents_subscription_id": mapping.AgentsSubscription,
		})
		if err != nil {
			return err
		}
		tag, err := scope.Q.Exec(ctx, `
INSERT INTO psa_halo_sync_pending
(tenant_id, requested_seq, desired_devices, desired_agents, customer_id, devices_subscription_id, agents_subscription_id)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (tenant_id) DO NOTHING`,
			scope.Tenant.String(), event.Seq, counts.Devices, counts.Agents,
			mapping.CustomerID, mapping.DevicesSubscription, mapping.AgentsSubscription)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errHaloSyncPending
		}
		claim = &pendingHaloSync{Tenant: scope.Tenant, Sequence: event.Seq, Counts: counts, Subscriptions: mapping}
		return nil
	})
	return claim, err
}

func readHaloSync(ctx context.Context, scope tenancy.Scope) (*pendingHaloSync, error) {
	claim := pendingHaloSync{Tenant: scope.Tenant}
	err := scope.Q.QueryRow(ctx, `
SELECT requested_seq, desired_devices, desired_agents, customer_id, devices_subscription_id, agents_subscription_id
FROM psa_halo_sync_pending WHERE tenant_id=$1`, scope.Tenant.String()).
		Scan(&claim.Sequence, &claim.Counts.Devices, &claim.Counts.Agents,
			&claim.Subscriptions.CustomerID, &claim.Subscriptions.DevicesSubscription, &claim.Subscriptions.AgentsSubscription)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &claim, nil
}

// resolve deletes only the exact attempt and appends its result in the same
// tenant transaction. A stale result cannot close a newer tenant attempt.
func (j haloSyncJournal) resolve(ctx context.Context, claim pendingHaloSync, outcome string) (bool, error) {
	bound, ok := tenancy.FromContext(ctx)
	if !ok || bound != claim.Tenant || claim.Sequence <= 0 {
		return false, tenancy.ErrNoTenant
	}
	if outcome != "confirmed" && outcome != "unconfirmed" {
		return false, fmt.Errorf("billing: invalid Halo sync outcome")
	}
	closed := false
	err := tenancy.InTenant(ctx, j.pool, func(ctx context.Context, scope tenancy.Scope) error {
		if err := tenancy.AcquireTenantWriteLease(ctx, scope); err != nil {
			return err
		}
		if err := lockPSAJournal(ctx, scope); err != nil {
			return err
		}
		tag, err := scope.Q.Exec(ctx, `
DELETE FROM psa_halo_sync_pending WHERE tenant_id=$1 AND requested_seq=$2`,
			scope.Tenant.String(), claim.Sequence)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return nil
		}
		closed = true
		return audit.TenantRecord(ctx, scope, "system:psa-billing", "billing.psa.sync.result", "halopsa", map[string]any{
			"request_seq": claim.Sequence, "outcome": outcome,
		})
	})
	return closed && err == nil, err
}
