// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// CustomDashboard is one user-built board (blind test G4). Layout is the
// API-validated panel layout, stored as JSON.
type CustomDashboard struct {
	ID        string          `json:"id"`
	TenantID  string          `json:"tenant_id"`
	OwnerID   string          `json:"owner_id"`
	Name      string          `json:"name"`
	Shared    bool            `json:"shared"`
	Layout    json.RawMessage `json:"layout"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// CustomDashboardInput is the writable part of a board.
type CustomDashboardInput struct {
	Name   string
	Shared bool
	Layout json.RawMessage
}

// CustomDashboards stores boards. Every statement filters on the scope's
// tenant as well as running under FORCE RLS (docs/guardrails.md G7-1).
type CustomDashboards struct{}

// maxCustomDashboardsPerOwner bounds one user's boards.
const maxCustomDashboardsPerOwner = 100

const customDashboardColumns = `id::text, tenant_id::text, owner_id, name, shared, layout, created_at, updated_at`

func scanCustomDashboard(row interface{ Scan(...any) error }) (CustomDashboard, error) {
	var d CustomDashboard
	var layout []byte
	if err := row.Scan(&d.ID, &d.TenantID, &d.OwnerID, &d.Name, &d.Shared, &layout, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return CustomDashboard{}, notFound("custom dashboard", err)
	}
	d.Layout = append(json.RawMessage(nil), layout...)
	return d, nil
}

// List returns the caller's boards and the tenant's shared ones, newest first.
func (CustomDashboards) List(ctx context.Context, s tenancy.Scope, userID string) ([]CustomDashboard, error) {
	rows, err := s.Q.Query(ctx, `
		SELECT `+customDashboardColumns+`
		  FROM custom_dashboards
		 WHERE tenant_id = $1 AND (owner_id = $2 OR shared)
		 ORDER BY updated_at DESC, id LIMIT 200`, s.Tenant.String(), userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (CustomDashboard, error) {
		return scanCustomDashboard(r)
	})
}

// Get returns a board the caller owns or that is shared in the tenant.
// Missing, private-to-someone-else and cross-tenant IDs are indistinguishable.
func (CustomDashboards) Get(ctx context.Context, s tenancy.Scope, id, userID string) (CustomDashboard, error) {
	return scanCustomDashboard(s.Q.QueryRow(ctx, `
		SELECT `+customDashboardColumns+`
		  FROM custom_dashboards
		 WHERE tenant_id = $1 AND id::text = $2 AND (owner_id = $3 OR shared)`,
		s.Tenant.String(), id, userID))
}

// Create saves a new board owned by ownerID.
func (CustomDashboards) Create(ctx context.Context, s tenancy.Scope, ownerID string, in CustomDashboardInput) (CustomDashboard, error) {
	if !json.Valid(in.Layout) {
		return CustomDashboard{}, apierror.Validation("dashboard layout is not valid JSON")
	}
	var n int
	if err := s.Q.QueryRow(ctx, `SELECT count(*) FROM custom_dashboards WHERE tenant_id = $1 AND owner_id = $2`,
		s.Tenant.String(), ownerID).Scan(&n); err != nil {
		return CustomDashboard{}, err
	}
	if n >= maxCustomDashboardsPerOwner {
		return CustomDashboard{}, apierror.Validation("you already have 100 custom dashboards; delete one first")
	}
	d, err := scanCustomDashboard(s.Q.QueryRow(ctx, `
		INSERT INTO custom_dashboards (tenant_id, owner_id, name, shared, layout)
		VALUES ($1, $2, $3, $4, $5::jsonb)
		RETURNING `+customDashboardColumns,
		s.Tenant.String(), ownerID, in.Name, in.Shared, string(in.Layout)))
	if err != nil {
		return CustomDashboard{}, mapWriteErr("custom dashboard", err)
	}
	return d, nil
}

// Update replaces the board's name, sharing and layout. Only the owner can
// change a board; anyone else gets not-found.
func (CustomDashboards) Update(ctx context.Context, s tenancy.Scope, id, ownerID string, in CustomDashboardInput) (CustomDashboard, error) {
	if !json.Valid(in.Layout) {
		return CustomDashboard{}, apierror.Validation("dashboard layout is not valid JSON")
	}
	d, err := scanCustomDashboard(s.Q.QueryRow(ctx, `
		UPDATE custom_dashboards
		   SET name = $4, shared = $5, layout = $6::jsonb, updated_at = now()
		 WHERE tenant_id = $1 AND id::text = $2 AND owner_id = $3
		RETURNING `+customDashboardColumns,
		s.Tenant.String(), id, ownerID, in.Name, in.Shared, string(in.Layout)))
	if err != nil {
		return CustomDashboard{}, mapWriteErr("custom dashboard", err)
	}
	return d, nil
}

// Delete removes a board the caller owns.
func (CustomDashboards) Delete(ctx context.Context, s tenancy.Scope, id, ownerID string) error {
	tag, err := s.Q.Exec(ctx, `
		DELETE FROM custom_dashboards
		 WHERE tenant_id = $1 AND id::text = $2 AND owner_id = $3`,
		s.Tenant.String(), id, ownerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apierror.NotFound("custom dashboard not found")
	}
	return nil
}

// UnknownTests returns the ids in ids that are not tests in the scope's
// tenant, so a board can never point at another tenant's test.
func (CustomDashboards) UnknownTests(ctx context.Context, s tenancy.Scope, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.Q.Query(ctx, `
		SELECT want FROM unnest($2::text[]) AS want
		 WHERE NOT EXISTS (SELECT 1 FROM tests t WHERE t.tenant_id = $1 AND t.id::text = want)
		 ORDER BY want`, s.Tenant.String(), ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
