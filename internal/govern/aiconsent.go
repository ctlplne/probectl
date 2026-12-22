// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package govern

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// A tenant's consent to send its data to an AI outside probectl is a core
// setting: the AI egress gate asks for it on every edition, so every edition
// needs a way to give it and to take it back. The full governance policy, with
// its classification and masking rules, stays the Enterprise surface
// (ChangeTenantPolicy). Both write tenant_governance.ai_remote_egress; this path
// touches no other column.

// TenantAIConsent reports whether the tenant has agreed to send its data to an
// AI outside probectl. No row means nobody has agreed. The read runs under the
// tenant's own RLS scope.
func (s *PolicyStore) TenantAIConsent(ctx context.Context, tenantID string) (bool, error) {
	var allowed bool
	err := tenancy.InTenant(tenancy.WithTenant(ctx, tenancy.ID(tenantID)), s.pool, func(ctx context.Context, sc tenancy.Scope) error {
		var e error
		allowed, e = scanAIConsent(sc.Q.QueryRow(ctx, `SELECT ai_remote_egress FROM tenant_governance WHERE tenant_id = $1`, tenantID))
		return e
	})
	return allowed, err
}

// SetTenantAIConsent records the tenant's answer and its audit receipt in one
// transaction, so consent never changes without a record of who changed it.
// auditTx receives the answer this write replaces, read under the row's lock.
func (s *PolicyStore) SetTenantAIConsent(ctx context.Context, tenantID string, allowed bool, by string, auditTx func(ctx context.Context, sc tenancy.Scope, prior bool) error) error {
	if auditTx == nil {
		return ErrAuditReceiptRequired
	}
	var prior bool
	return s.auditedWrite(ctx, tenantID, func(ctx context.Context, q tenancy.Querier) error {
		if err := lockGovernanceSetting(ctx, q, "ai_remote_egress", tenantID); err != nil {
			return err
		}
		var err error
		prior, err = scanAIConsent(q.QueryRow(ctx, `SELECT ai_remote_egress FROM tenant_governance WHERE tenant_id = $1 FOR UPDATE`, tenantID))
		if err != nil {
			return err
		}
		_, err = q.Exec(ctx, `
			INSERT INTO tenant_governance (tenant_id, ai_remote_egress, updated_at, updated_by)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET
				ai_remote_egress = excluded.ai_remote_egress,
				updated_at       = excluded.updated_at,
				updated_by       = excluded.updated_by`,
			tenantID, allowed, time.Now().UTC(), by)
		return err
	}, func(ctx context.Context, sc tenancy.Scope) error { return auditTx(ctx, sc, prior) })
}

func scanAIConsent(row pgx.Row) (bool, error) {
	var allowed bool
	err := row.Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return allowed, err
}
