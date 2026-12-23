// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/probectl/internal/tenancy"
)

// routeEvidencePrunedAtOnce bounds one transaction, because flows wait for the lock it holds.
const routeEvidencePrunedAtOnce = 20000

// NewRouteEvidencePruner returns what deletes the route evidence of a tenant's flows once
// the flows themselves are gone: all of it from before the given time, or none by age for
// the zero time. It also clears receipts that earlier releases kept for flows that could
// never have evidence, because the tenant assigned no exporter to a routing context.
func NewRouteEvidencePruner(pool *pgxpool.Pool) func(context.Context, string, time.Time) (int64, error) {
	return func(ctx context.Context, tenant string, before time.Time) (int64, error) {
		ctx = tenancy.WithSiloTableLock(tenancy.WithTenant(ctx, tenancy.ID(tenant)))
		var pruned int64
		remove := func(statement string, args ...any) error {
			for {
				var removed int64
				if err := tenancy.InTenant(ctx, pool, func(ctx context.Context, sc tenancy.Scope) error {
					if err := tenancy.LockTenantAuditStream(ctx, sc.Q, tenant); err != nil {
						return err
					}
					if err := lockBGPRoutingState(ctx, sc); err != nil {
						return err
					}
					tag, err := sc.Q.Exec(ctx, statement, append([]any{tenant, routeEvidencePrunedAtOnce}, args...)...)
					removed = tag.RowsAffected()
					return err
				}); err != nil {
					return err
				}
				pruned += removed
				if removed < routeEvidencePrunedAtOnce {
					return nil
				}
			}
		}
		if err := remove(`DELETE FROM bgp_flow_capture_receipts WHERE tenant_id=$1 AND flow_key IN (
			SELECT flow_key FROM bgp_flow_capture_receipts WHERE tenant_id=$1 AND outcome='unavailable'
			  AND NOT EXISTS (SELECT 1 FROM entity_source_contexts WHERE tenant_id=$1 AND source_kind='flow_exporter') LIMIT $2)`); err != nil {
			return pruned, err
		}
		if before.IsZero() {
			return pruned, nil
		}
		for _, table := range []string{"bgp_flow_capture_receipts", "bgp_flow_capture_intents"} {
			if err := remove(`DELETE FROM `+table+` WHERE tenant_id=$1 AND flow_key IN (
				SELECT flow_key FROM `+table+` WHERE tenant_id=$1 AND captured_at_unix_nanos<$3 LIMIT $2)`, before.UnixNano()); err != nil {
				return pruned, err
			}
		}
		return pruned, remove(`DELETE FROM bgp_flow_capture_objects WHERE tenant_id=$1 AND digest IN (
			SELECT object.digest FROM bgp_flow_capture_objects object WHERE object.tenant_id=$1
			  AND NOT EXISTS (SELECT 1 FROM bgp_flow_capture_payloads link WHERE link.tenant_id=$1 AND link.facts_digest=object.digest)
			  AND NOT EXISTS (SELECT 1 FROM bgp_flow_capture_payloads link WHERE link.tenant_id=$1 AND link.clocks_digest=object.digest)
			  AND NOT EXISTS (SELECT 1 FROM bgp_flow_capture_intent_payloads link WHERE link.tenant_id=$1 AND link.facts_digest=object.digest)
			  AND NOT EXISTS (SELECT 1 FROM bgp_flow_capture_intent_payloads link WHERE link.tenant_id=$1 AND link.clocks_digest=object.digest) LIMIT $2)`)
	}
}
