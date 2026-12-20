// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// TenantCostMaps is a tenant's own cost maps (FX-48, F41). Revision 0 means
// the tenant has never set any.
type TenantCostMaps struct {
	Zones     string     `json:"zones"`
	Services  string     `json:"services"`
	Budgets   string     `json:"budgets"`
	Revision  int        `json:"revision"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// CostMaps reads and writes a tenant's cost maps under its RLS scope.
type CostMaps struct{}

// Get returns the tenant's maps, or empty maps at revision 0.
func (CostMaps) Get(ctx context.Context, s tenancy.Scope) (TenantCostMaps, error) {
	var m TenantCostMaps
	var at time.Time
	err := s.Q.QueryRow(ctx, `SELECT zones, services, budgets, revision, updated_at FROM tenant_cost_maps WHERE tenant_id = $1`,
		s.Tenant.String()).Scan(&m.Zones, &m.Services, &m.Budgets, &m.Revision, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantCostMaps{}, nil
	}
	if err != nil {
		return TenantCostMaps{}, err
	}
	m.UpdatedAt = &at
	return m, nil
}

// Put replaces the tenant's maps when the caller read the current revision
// (0 for a tenant that has none); an older revision is a conflict.
func (CostMaps) Put(ctx context.Context, s tenancy.Scope, m TenantCostMaps) (TenantCostMaps, error) {
	var out TenantCostMaps
	var at time.Time
	var err error
	if m.Revision == 0 {
		err = s.Q.QueryRow(ctx, `INSERT INTO tenant_cost_maps (tenant_id, zones, services, budgets) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO NOTHING RETURNING zones, services, budgets, revision, updated_at`,
			s.Tenant.String(), m.Zones, m.Services, m.Budgets).Scan(&out.Zones, &out.Services, &out.Budgets, &out.Revision, &at)
	} else {
		err = s.Q.QueryRow(ctx, `UPDATE tenant_cost_maps SET zones = $2, services = $3, budgets = $4, revision = revision + 1, updated_at = now()
			WHERE tenant_id = $1 AND revision = $5 RETURNING zones, services, budgets, revision, updated_at`,
			s.Tenant.String(), m.Zones, m.Services, m.Budgets, m.Revision).Scan(&out.Zones, &out.Services, &out.Budgets, &out.Revision, &at)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantCostMaps{}, apierror.Conflict("the cost maps changed since they were read; read them again")
	}
	if err != nil {
		return TenantCostMaps{}, err
	}
	out.UpdatedAt = &at
	return out, nil
}
