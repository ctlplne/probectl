// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/probectl/internal/apierror"
	"github.com/ctlplne/probectl/internal/cost"
	"github.com/ctlplne/probectl/internal/tenancy"
)

// MaxCostLinks is how many links a tenant can price.
const MaxCostLinks = 200

// CostLink is a link that the tenant pays for by its busy rate.
type CostLink struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Device is the address that probectl polls. The interface goes by its name, or by its
	// index where the device gives none.
	Device  string `json:"device"`
	IfName  string `json:"if_name"`
	IfIndex string `json:"if_index"`
	// SpeedMbps is what the line lets through, where that is less than its port could do.
	// 0 leaves it at what the device says.
	SpeedMbps float64 `json:"speed_mbps"`
	cost.LinkTerms
	Currency  string    `json:"currency"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CostLinks keeps the tenants' priced links.
type CostLinks struct{}

const costLinkColumns = `id::text, name, device, if_name, if_index, speed_mbps, price_per_mbps, commit_mbps, monthly_fee, currency, created_at, updated_at`

func scanCostLink(row pgx.CollectableRow) (l CostLink, err error) {
	err = row.Scan(&l.ID, &l.Name, &l.Device, &l.IfName, &l.IfIndex, &l.SpeedMbps, &l.PricePerMbps, &l.CommitMbps, &l.MonthlyFee, &l.Currency, &l.CreatedAt, &l.UpdatedAt)
	return l, err
}

// List returns the tenant's links by name.
func (CostLinks) List(ctx context.Context, s tenancy.Scope) ([]CostLink, error) {
	rows, err := s.Q.Query(ctx, `SELECT `+costLinkColumns+` FROM cost_links WHERE tenant_id = $1 ORDER BY lower(name)`, s.Tenant.String())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCostLink)
}

// Save adds a link, or replaces the one with this id.
func (CostLinks) Save(ctx context.Context, s tenancy.Scope, l CostLink) (CostLink, error) {
	args := []any{s.Tenant.String(), l.Name, l.Device, l.IfName, l.IfIndex, l.PricePerMbps, l.CommitMbps, l.MonthlyFee, l.Currency, l.SpeedMbps}
	query := `INSERT INTO cost_links (tenant_id, name, device, if_name, if_index, price_per_mbps, commit_mbps, monthly_fee, currency, speed_mbps)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10 WHERE (SELECT count(*) FROM cost_links WHERE tenant_id = $1) < $11 RETURNING ` + costLinkColumns
	if l.ID == "" {
		args = append(args, MaxCostLinks)
	} else {
		query = `UPDATE cost_links SET name = $2, device = $3, if_name = $4, if_index = $5, price_per_mbps = $6, commit_mbps = $7, monthly_fee = $8, currency = $9, speed_mbps = $10, updated_at = now()
			WHERE tenant_id = $1 AND id = $11 RETURNING ` + costLinkColumns
		args = append(args, l.ID)
	}
	rows, err := s.Q.Query(ctx, query, args...)
	if err != nil {
		return CostLink{}, err
	}
	saved, err := pgx.CollectExactlyOneRow(rows, scanCostLink)
	var taken *pgconn.PgError
	switch {
	case errors.As(err, &taken) && taken.Code == "23505":
		return CostLink{}, apierror.Conflict("another link has this name")
	case errors.Is(err, pgx.ErrNoRows) && l.ID == "":
		return CostLink{}, apierror.Validation(fmt.Sprintf("a tenant can price %d links; remove one first", MaxCostLinks))
	case errors.Is(err, pgx.ErrNoRows):
		return CostLink{}, apierror.NotFound("link not found")
	}
	return saved, err
}

// Delete forgets a link's price and says which it was.
func (CostLinks) Delete(ctx context.Context, s tenancy.Scope, id string) (CostLink, error) {
	rows, err := s.Q.Query(ctx, `DELETE FROM cost_links WHERE tenant_id = $1 AND id = $2 RETURNING `+costLinkColumns, s.Tenant.String(), id)
	if err != nil {
		return CostLink{}, err
	}
	gone, err := pgx.CollectExactlyOneRow(rows, scanCostLink)
	if errors.Is(err, pgx.ErrNoRows) {
		return CostLink{}, apierror.NotFound("link not found")
	}
	return gone, err
}
