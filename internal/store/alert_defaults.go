// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"

	"github.com/ctlplne/probectl/internal/alert"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// EnsureDefaultRules gives the caller's tenant the default alert rule pack
// (alert.DefaultRules). It is idempotent: a rule whose name the tenant already
// uses is left exactly as it is, so an operator's edit survives. Call it when a
// tenant is created, never on every boot, so a default an operator deleted is
// not brought back. Migration 0286 backfilled the tenants that existed before.
func (AlertRules) EnsureDefaultRules(ctx context.Context, s tenancy.Scope) (int, error) {
	created := 0
	for _, r := range alert.DefaultRules() {
		tag, err := s.Q.Exec(ctx,
			`INSERT INTO alert_rules
			   (tenant_id, name, enabled, metric, type, comparison, threshold, for_n, severity)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			 ON CONFLICT (tenant_id, name) DO NOTHING`,
			s.Tenant.String(), r.Name, r.Enabled, r.Metric, string(r.Type),
			string(r.Comparison), r.Threshold, r.ForN, string(r.Severity))
		if err != nil {
			return created, mapWriteErr("default alert rule", err)
		}
		created += int(tag.RowsAffected())
	}
	return created, nil
}
